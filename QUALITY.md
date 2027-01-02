# 品質の羅針盤（QUALITY.md）

**どこを・何で・どれだけ確かめるか**を、汎用認証サイトについて決めた文書。人が決め、エージェントが従う。

- **共通の決まりは [`QUALITY.common.md`](QUALITY.common.md)**（OpenTouryoCodingAgentAssets の配布物。ここでは直さない）。**節の番号は同じ**で、本書には各節の汎用認証サイトの中身だけを書く
- **エージェントは、変更の前に本書と `QUALITY.common.md` を読む**（[`AGENTS.md`](AGENTS.md) から参照し、`CLAUDE.md` から読み込んでいる）
- 方針の経緯と、Open棟梁 との共通部分は Wiki の
  [品質の羅針盤（方針案）](https://github.com/NetDevInfraWGinOSSConsortium/NetDevInfraWiki/wiki/OTR_QualityCompass)。
  導入は [#315](https://github.com/OpenTouryoProject/MultiPurposeAuthSite/issues/315)
  （Open棟梁 は [OpenTouryo#640](https://github.com/OpenTouryoProject/OpenTouryo/issues/640)）。
  共通と固有に分けたのは OpenTouryoCodingAgentAssets#21

> **人は個々の変更を細かく見るより、羅針盤を決める役を担う。**
> エージェントは、作業がどの名前空間に当たるかを本書で引き、その重みで確かめ、報告する。

## このリポジトリの値

`QUALITY.common.md` の「このリポジトリの値」は、この表を指す。

| 項目 | 値 |
|---|---|
| 検出器の置き場所 | `root`（`CheckExpectationChange.ps1`・`rules.common.psd1`・`rules.psd1`） |
| 判定の用例の置き場所 | `root/files/tools/ExpectationGuard.Tests`（製品のソースの隣を避けて、道具の置き場所に置く） |
| 入れ直しのコマンド | `<アセット>\install\install.ps1 -TargetRoot <このリポジトリ> -IncludeQualityGuard -QualityGuardPath root -QualityGuardTestsPath root/files/tools/ExpectationGuard.Tests`（`-Product` は付けない。`AGENTS.md`・`CLAUDE.md` はこのリポジトリが持つ） |
| 宛先のブランチ（段 3 で検査する PR の宛先） | `develop`・`master`（[`expectation-change.yml`](.github/workflows/expectation-change.yml)） |
| 必須のチェック | `expectation-change`・`testcases-regenerated` |
| 共有の作業ブランチ | `5th_agent` など（ほかの人・セッションも push する。メッセージを書き直さない） |
| 変更のレビュー役（4 節） | [`quality-reviewer`](.claude/agents/quality-reviewer.md)（`model: sonnet`。#347。Open棟梁 と同じ形。OpenTouryo#680） |
| 回帰テストの名前 | `RT-<Issue>`（`TestReport` の識別子） |

### 一次情報

**本書には方針と表だけを置く。** 手順は各文書が一次情報である。

| 内容 | 一次情報 |
|---|---|
| 検証の手順・回す範囲 | [`root/10_CHEATSHEET.md`](root/10_CHEATSHEET.md) 1 節、[`root/14_TESTING.md`](root/14_TESTING.md) |
| コーディング規約 | [`root/11_CODING.md`](root/11_CODING.md) |
| テストケース | [`Tests/TESTCASES.md`](root/programs/Tests/TESTCASES.md)（生成物。一次情報はテスト コード） |
| カバレッジの値と、届いていない箇所 | [`Tests/COVERAGE.md`](root/programs/Tests/COVERAGE.md) |
| セキュリティの指摘の扱い | [`AGENTS.md`](AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」、[`Security.ja.md`](Security.ja.md) |

---

## 1. 品質マップ

**単位**：名前空間。接頭辞 `MultiPurposeAuthSite.` は省略する（フォルダは `root/programs/CommonLibrary/` の下。`Controllers` は両版のサイトの下）。

| 名前空間 | リスク | 正の根拠 | 検証の手段 | 人が必ず見る箇所 |
|---|---|---|---|---|
| `TokenProviders` | **高** | OAuth2 / OIDC の RFC・仕様 | E2E（両版）、**適合性テスト**（2 節） | 検証を省く分岐、トークンの紐付け、既定値の変更 |
| `Extensions.Sts` | **高** | 拡張仕様（FAPI・CIBA・JAR・PAR・DPoP・Logout・Discovery など） | E2E（両版）、**適合性テスト**（2 節） | 同上。**OpenTouryo のアセンブリの更新** |
| `SamlProviders` | **高** | SAML2 の仕様（OASIS） | E2E（両版） | 署名の対象と消費する要素の一致。**OpenTouryo のアセンブリの更新** |
| `Controllers` | **高** | OAuth2 / OIDC・SAML2 の仕様、[`ANALYSIS-IdP.md`](root/programs/ANALYSIS-IdP.md) | E2E（両版。net48 と net10.0 の差）、**適合性テスト**（2 節。net10.0 版） | サインイン・同意・CSRF、既定値の変更 |
| `Extensions.FIDO` | **高** | WebAuthn・FIDO の仕様 | E2E（両版） | 署名の検証、チャレンジの扱い |
| `Util.Sts`・`Util.IdP` | **中〜高** | 呼び出し元の仕様 | E2E（両版） | クライアントの解決、鍵の扱い |
| `Password` | **中〜高** | パスワードのハッシュの方式 | E2E（両版） | 既定のアルゴリズム、既存のハッシュの互換性 |
| `Data` | **中〜高** | 各 DBMS の文法 | E2E（`mem`・`sql`・`ora`・`npg`）、`CompareDdl.ps1` | DDL の変更（配備済みの DB）、SQL の組み立て、3 方言の一致 |
| `Manager`・`Co` | 中 | [`CommonLibrary/ANALYSIS.md`](root/programs/CommonLibrary/ANALYSIS.md) | E2E（両版） | 設定の既定値（`Co`）の変更 |
| `Network`・`Notifications`・`Entity`・`ViewModels`・`Log` | 中〜低 | — | E2E（両版） | 外への送信先、例外の扱い |
| `Util.Test` | 低（**製品の経路に無い**） | — | E2E が使う | **製品の経路から呼ばれるようにならないか**（例外は、`IsDebug` か `SeedsTestData` で閉じた 1 行のフック。`TestOutbox`・`TestClients.RegisterInStore`。**テスト用の口 `TestResource` は、`IsDebug` と `IsLockedDownTestEndpoints` の両方で閉じる**。#425） |
| ツール（`CommandLineTools`）・`DesignNotes` | 低 | — | ビルド | 原則として見ない |

- **OpenTouryo のアセンブリ（`OpenTouryoAssemblies`）を更新するときは、E2E を通す。**
  検証の中身（DPoP の `htu`、大文字小文字の比べ方、SAML2 の `SigAlg`、JARM の `error` の応答など）がそちらにあるため、
  ソースの差分に現れないまま振る舞いが変わる（OpenTouryo#642〜#644 が実例）
- **IdP の名前空間（リスク「高」）の検証の手段は、2 つの一覧で漏れを確かめる。** 仕様の MUST の側から [`ANALYSIS-IdP.requirement.md`](root/programs/ANALYSIS-IdP/ANALYSIS-IdP.requirement.md)（要求の一覧。#469・#487）、攻撃の手口の側から [`ANALYSIS-IdP.threat.md`](root/programs/ANALYSIS-IdP/ANALYSIS-IdP.threat.md)（脅威の一覧。RFC 9700・RFC 8725・OIDC Core §16・FAPI 2.0 Attacker Model・OWASP ASVS 5.0.0 の L1・L2。#486）。**どちらも行ごとに、測るテスト（適合性テスト・E2E・単体）と判定を持つ。** 不適合の行を直したら、そのコミットで判定を「測る」にし、測るテストを書く
- 検証の手段の具体（どのスクリプトを、どの引数で回すか）は [`AGENTS.md`](AGENTS.md)「検証は、変更の届く範囲で決める」と [`root/10_CHEATSHEET.md`](root/10_CHEATSHEET.md) 1 節による

---

## 2. 正の定義

- **根拠**：`TestReport` の `basis`（`TESTCASES.md` の「根拠」）に書く。書き方は 7 節
- **観測の扱い**
  - 検証（`Verify`・`VerifyEqual`）は、外れればテストは落ちる。観測（`Observe`）は記録する。**判定しない**
  - **Open棟梁 との違い：こちらの観測は落ちない。** サイトは外から叩く対象で、仕様が幅を持つ項目を合否に混ぜると「通った」の意味が薄まるため
  - **単体テスト（`Tests/UnitTests`）に観測は無い。** 判定できる値だけを書き、`[Basis]` に根拠を書く（7 節。Open棟梁 の `[Observation]` は流用しない。#324）
  - **落ちない代わりに、前回の実行と比べて差分を報告する**（`2_RunAllTests.ps1` が [`CompareObservations.ps1`](root/CompareObservations.ps1) を呼ぶ。報告書の末尾と画面に出る）。
    **判定はせず、合否にも関わらない。** 変わってよいかは人が判断する
  - **前回の値はコミットしない**（`Result` に置く）。配備ごとの値や、サインイン中の利用者の名前を含む画面の文面が入るため
- **外部の基準を、最終的な正とする。** 適合性テスト（OpenID Foundation の Conformance Suite。`ANALYSIS-IdP.md` の D-14。**#350 で入れた**）。
  回し方・プラン・結果の読み方は [`14_TESTING.md`](root/14_TESTING.md) 5 節「適合性テスト」と [`container/CTS/README.md`](container/CTS/README.md)
  - **いつ回すか**：**(1) リリースの前に、全プランを回す。(2) 適合性テストで見つかった不適合を直す Issue では、`fixed` の前に、そのプランを回す。**
    **(1) は CI（`.github/workflows/conformance.yml`）が master 宛ての PR で回す**（週 1 回も回す。#439）。**(2) は手元で回す**（報告書で理由を読むため。CI は報告書を残さない）。
    **普段の作業（`fixing`・ほかの `fixed`）では回さなくてよい**（Conformance Suite のコンテナがメモリを使い、手元で全プランを回すと 3 時間ほどかかる。E2E の通しには入れない）
  - **合否**：**今の正しい形でも FAILED・時間切れが残る**ので、**モジュールごとの基準（`container/CTS/ResultBaseline.csv`）と比べ、違えば落とす**（良くなった方向も。基準の更新を促す。`CompareResults.ps1`。#439）。
    **まれな自動操作のぶれは回し直し（2 回まで）で拾い、それでも残った差は落とす**（#439 では残ったぶれを警告に留めていたが、原因（サインインの画面）を #440 で直したので外した）。
    **不適合を直したら、そのコミットで基準も直す**（`ReviewBaseline.csv` と同じ）
  - **結果の扱い**：落ちたものは、**環境（Conformance Suite の設定・自動操作）の不足か、OP の不適合かを仕分け**、不適合は原因ごとに Issue にする（セキュリティの弱点の疑いなら、公開する前に人に聞く。[`AGENTS.md`](AGENTS.md)）。
    **結果（`container/CTS/out/`）はコミットしない**（配備ごとの値と、テスト利用者のパスワード・クライアントの秘密鍵を含む）
  - **自動では回せないモジュールがある**（利用者が拒否する操作など。`container/CTS/README.md`）。**REVIEW（画面の写しで合否を付ける判定）は、エージェントが報告書のログに残った OP の応答から合否を付け、人がその表を承認する**（`container/CTS/ExtractReview.ps1`。全プランの実行のたびに、基準 `ReviewBaseline.csv` と比べ、変わったものだけ付け直す。#417）
  - **相手は net10.0 版だけ**（判定の大半は `CommonLibrary` で共通。両版の差は E2E が測る）

---

## 3. 期待値の変更と、その承認

### 期待値の変更に当たるもの

**TESTCASES.md ではなく、テスト コードの差分で見る。** TESTCASES.md は生成物で、作り直しには E2E の実行が要るためである。

| 対象 | 期待値の変更に当たるもの |
|---|---|
| テスト（`root/programs/Tests/**/*.cs`） | テストの削除（`[Fact]`・`[Theory]`・`[SkippableFact]`・`[SkippableTheory]`・`[InlineData]`・`[MemberData]` などの行の削除） |
| | Skip の追加（`Skip.If(`・`Skip.IfNot(`・`Skip =`・`SkipException(`） |
| | 検証の削除（`.Verify(`・`.VerifyEqual(` の行の削除。`Observe` への移動を含む。`UnitTests` の下では `Assert.`・`[Basis(` の行の削除も） |
| | 根拠の変更（`Report` の `basis` が、識別子ごとに変わった・消えた） |

- Skip の正当な使い方：DB やコンテナが無い、片方の版だけの機能
- **仕組みのファイル**には、共通のものに加えて `TestReport.cs` が当たる（`rules.psd1` が足した）。`Verify` が落ちなくなれば、すべてのテストが通るからである

### このリポジトリの規則（#335）

| ファイル（`root/`） | 持ち主 | 中身 |
|---|---|---|
| `rules.psd1` | このリポジトリ | このリポジトリの規則（テストの属性・Skip・`Verify` と単体テストの `Assert.`・`[Basis(` の削除・`Report` の `basis`・`TESTCASES.md`・`TrailerRequirements`） |

- 写し（本体・共通の規則・判定の用例・フック・突き合わせ役）は `QUALITY.common.md` 3 節の表のとおり。Open棟梁 も同じ本体を写して使う（OpenTouryo#657）
- **要確認**の範囲（`rules.psd1` の `ReviewScope`）は書かない＝リポジトリ全体（`DiffScope` はテストの範囲で、要確認には使わない）
- **置き換えの前後で、導入の後の全コミット（62 件）の判定が同じ**であることを確かめた（PowerShell 7・5.1。#335）
- 段 2 の有効化・PR の前の確かめ・CI で止まったときは `QUALITY.common.md` 3 節。CI で止まったときに外さない必須のチェックは、「このリポジトリの値」の 2 つ

### TESTCASES.md の作り直しの漏れ

**CI では作り直さず、検出だけ行う**（作り直しには DB・コンテナが要る）。
同じワークフローのジョブ `testcases-regenerated` が、**テストの文面**（`TestReport` に渡す文面とメソッド名）**が変わったのに `TESTCASES.md` が変わっていない** PR を落とす。
手元では、`root` で `.\CheckExpectationChange.ps1 -Range develop..HEAD -CheckGenerated`
（**`-CheckTestCases` から改名した**。#335。共通の本体では、生成物の確認は規則の `GeneratedRules` で決まる）。

- **通しの既定から外れるテスト**（`-ShortLifetimes` などの特別な構成）は原本に載らない。
  そのときは、コミットのトレーラーに `TestCases-Unchanged: <理由>` と書く

---

## 4. レビューの観点

**名前空間に応じて、次を確かめる。** どの名前空間でも見る観点は `QUALITY.common.md` 4 節にある。

### OIDC / OAuth2（`TokenProviders`・`Extensions.Sts`・`Controllers`）

- [ ] `state`・`nonce`、`redirect_uri` の完全一致、PKCE
- [ ] トークンの紐付け（mTLS・DPoP）、クライアントとトークン・コードの紐付け。
  **トークンを作る経路（`ProtectFromPayload` / `CreateFromClaims`）で、縛り（`cnf`）が揃っているか** —
  **client_credentials・ROPC・device_code だけ、証明書に縛っていなかった**（#346。`RT-346.7`・`.8`）。
  **縛る証明書は、認証で確かめたものか**（クライアント認証を通らない経路では、提示されただけの証明書が残る）。
  **トークンを出す口は、トークン エンドポイントだけではない** — **認可エンドポイントの Implicit・Hybrid も access_token を出す。**
  **強制（送信者の拘束の必須など）を、出すすべての口で揃えたか**（#346。`RT-346.9`）。
  **プロファイルが登録種別に求める縛りを、登録の項目だけに任せていないか** — **fapi2 の登録でも、縛りの項目を立てていなければ、`private_key_jwt` の要求に縛りの無い Bearer のトークンを出していた**（FAPI 2.0 Security Profile §5.3.2.1 の 4。#429。`RT-429.1`〜`.3`）。**1 つの登録種別に強制を入れたら、同じ規定を取り込むほかの種別も見る** — **#429 は fapi2 だけに入れ、FAPI 1.0 Advanced §5.2.2 の 5（FAPI-CIBA §5.2.2 が取り込む）の fapi1・fapi_ciba には、Bearer のトークンを出していた**（#499・#502。`RT-499.1`・`.2`・`RT-502.1`。登録種別ごとの表 `ANALYSIS-IdP.profile.md` の棚卸しで見つけた）。**強制を足すなら、許されない組み合わせの断り方（`unauthorized_client`）を先に変えていないか**も見る（`RT-424.3`）。
  **経路 × 証明の表（`ClientModePolicy`）の行が、プロファイルの認めない証明を通していないか** — **fapi1 は PKCE だけ（クライアント認証なし）の引き換えを、fapi_ciba は `client_secret` の認証を通していた**（FAPI 1.0 Advanced §5.2.2 の 14・16。#500・#501。`RT-500.1`・`RT-501.*`）。**表を移したときに引き継いだ行は、意図の記録が無ければ原典と照らし直す**（#224 で引き継いだ行だった）。**表で許すかを、トークンを出す口だけでなく、その前の口（`/ciba_authz`・`/par`）でも証明と突き合わせているか**も見る（`/ciba_authz` も `/par` も証明を捨てていた。#503。`RT-503.1`。**証明を捨てる `out ClientModePolicy.Proof _` を grep する**。**`/revoke`・`/introspect` も捨てていた**（#504。`RT-504.*`）。**経路の無い口は、表のどれかの経路で許す証明だけを通す**（`IsAllowedOnAnyFlow`））
  **認証の方法と縛り方を、混ぜていないか**（RFC 8705 §4・RFC 9449 §1 は別々に選べるとする） —
  **`tls_client_auth` で認証すると、DPoP で縛っても証明書にも縛り、DPoP だけで資源を呼ぶ RP が 401 になった**（#423。`RT-423.1`・`.2`）。
  **縛りを外す方向に直すなら、送信者に縛らないトークンが出る経路ができないか**も見る（FAPI 2.0 Security Profile §5.3.2.1 の 4。#423 は DPoP の鍵で縛るときだけ外す）
  **縛りを伝える口（トークン応答・照会）ごとに、`token_type` と `cnf` がそろっているか** — **照会は `cnf.jkt` を返すのに、`token_type` は縛りの有無を見ずに `bearer` だった**（RFC 9449 §6.2。#542。`RT-542.1`）
- [ ] **資源の側で、利用者の関わらないトークン（client_credentials・JWT Bearer）を、利用者のトークンと見分けているか**（RFC 9700 §4.15.1）。**このトークンの `sub` はクライアントの識別の名前（管理画面・動的登録では所有者の利用者名）で、利用者名は利用者が決められる** — **資源の側は `sub` をまず利用者として引いたので、利用者名をほかの利用者の `Users.Id` にした利用者のクライアントが、その利用者として `/userinfo` を呼べた**（#544。`RT-544.*`）。**印のクレーム（`urn:mpas:client_token`）で見分け、トークンから利用者を引くときは `CmnAccessToken.UserOf` を通す**（`/userinfo`・CIBA・Push・動的登録の管理の口）。**資源の口を足したら、`GetUserFromSub` を直に呼んでいないかを grep する**
- [ ] **縛る鍵を受け取る口が複数あるとき、すべてを見ているか。**
  **PAR では、`dpop_jkt` と `DPoP` ヘッダのどちらでも `code` を縛る**（RFC 9449 §10.1 の MUST。両方が来たら一致を確かめる）。
  **`dpop_jkt` だけを見て、ヘッダを捨てていた**（#365。`RT-365.1`・`.2`）
- [ ] **縛るかどうかが、クライアントの種別で変わらないか。**
  **RFC 9449 §5 は、公開クライアントの `refresh_token` だけを DPoP の鍵に縛る**（秘密を持つクライアントは、クライアント認証で縛られている）。
  **種別によらず縛ると、鍵を作り直したクライアントが更新できなくなる**（#367。`RT-311.11`）。
  **入れ替え（ローテーション）も同じ** — **FAPI 2.0 は入れ替えないことを求める**（#367。`RT-367.1`）
- [ ] `alg` の固定（`none` を受けない）、`aud`・`iss`・`exp` の確認
- [ ] **出す JWT のヘッダの `kid` は、署名した鍵（`jwks_uri` に載る鍵）の `kid` か。**
  **Nested JWT（JWE の中の JWS）では、暗号化に使うクライアントの鍵の `kid` と取り違えやすい**（#352。`RT-352.1`）。
  **自己テスト（サーバとクライアントを兼ねる）では気付けない。** RP として、`kid` で `jwks_uri` から鍵を引いて確かめる
- [ ] **出す JWT のクレームが、その種類の仕様の必須・推奨の名前と形にそろっているか**（独自の名前だけで持っていないか）。**アクセス トークンに `client_id`（RFC 9068 §2.2 の REQUIRED）が無く、範囲は独自の `scopes`（配列）だけで、照会の応答も `scopes` で返していた**ので、RFC 9068・RFC 7662 に沿った資源サーバはクライアントも範囲も読めなかった（#584。`RT-584.*`）。**独自の名前は、読んでいる利用者がいれば残し、標準の名前を足す。** **独自の名前を消すときは、読む側（MPAS の中・Open棟梁 の部品）を先に標準の名前へ寄せ、利用者への影響（破壊的な変更）を文書に書く**（#589 で `scopes` を消した。Open棟梁 は OpenTouryo#838 で `scope` を読むようにしてから）。 **トークンを作る経路（`CreateFromClaims`・`ProtectFromPayload`）の両方に入れたか、id_token（アクセス トークンのクレームから作る。`ChangeToIdTokenFromAccessToken` の残す名前）に漏れないか**も見る
- [ ] **アクセス トークンのクレームを別の出力（照会の応答・id_token）に写すとき、出してよい名前を、完全な一致の一覧で決めているか。** **照会（`/introspect`）は、検証で積んだ `urn:oauth:claim:` のクレームを全部写し、照会の応答の項目ではない `nonce`（OIDC の認可要求・ID トークンに結び付く値）まで返していた**（#590。RFC 7662 §2.2 は独自の項目を認めるので、違反ではなく設計で決める。`RT-590.1`。`CmnEndpoints.IntrospectionClaimNames`）。**id_token の残す名前も、部分文字列の一致（`"iss sub aud …".IndexOf(名前)`）で決めていた**（`s`・`at`・`time`・空の名前も残り、比べ方も文化に依った。#589 で `CmnIdToken.KeptClaimNames` の完全な一致にした）。**後からトークンに積むクレームを増やすと、黙って別の出力に出る**（#584 で `client_id` を足したとき、id_token に出かけた）
- [ ] **出す JWT の `alg` は、登録（`id_token_signed_response_alg`）に従っているか。** **形（JWS / JWE）や経路ごとに、alg を決める箇所が分かれていないか** —
  **暗号化した id_token の中の JWS だけ、登録にかかわらず ES256 だった**（#355。`RT-355.1`）。
  **JARM の応答は、登録で選べず RS256 に固定だった**（#370。`RT-370.5`）。
  **登録が無いときの既定が、プロファイル（FAPI は RS256 を認めない）に合うか**も見る。
  **既定を変えるなら、相手（Open棟梁 で作った RP・同梱の自己テストのクライアント）がその alg を検証できるか**も見る（**Open棟梁 の RP 側の検証が、暗号化しない ES256 を受けなかった**ので、#370 では FAPI の登録の既定を ES256 にするのを見送り、**OpenTouryo#695 で直ってから変えた**。#394。`RT-394.1`）。
  **見送ったときは、相手の側の Issue と、直ったら何をするかを、コードのコメントと文書に残す**（#370 の見送りは、Open棟梁 の更新の知らせで拾えた）。
  **alg で決まる値（at_hash・c_hash・s_hash のハッシュ）も、署名と同じ alg に揃っているか** — **alg を 384・512 に広げた（#129）とき、ハッシュは SHA-256 のままだった**（OIDC Core 1.0 §3.1.3.6。#453。`RT-453.1`）。
  **自分で作って自分で確かめる経路（同じ部品の SHA-256 固定の版）では気付けない。** **Open棟梁 の更新で、受ける側の規則が厳しくなったら、MPAS が作る側の値もその規則に合うかを見る**（OpenTouryo#730 の「MPAS への影響」で知った）
- [ ] **受ける JWT（Request Object など）の alg は、鍵の種類と食い違っていないか。プロファイルが認めない alg を受けていないか。**
  **Request Object を RS256 でしか検証できず、FAPI の RP の ES256 を断っていた。一方で FAPI の登録の RS256 は受けていた**（#370。`RT-370.1`〜`.4`）。
  **受ける alg を変えたら、その alg で作っている既存のテスト（と自己テストのクライアント）が、測りたい理由より先に alg で断られていないか**も見る。
  **受ける JWT ごとに、alg の扱いがそろっているか**も見る — **Request Object は PS256 を受けて FAPI の RS256 を断るのに、`client_assertion` と CIBA の要求は PS256 を受けなかった**（#395。`RT-395.1`・`.2`）。
  **鍵の種類（`kty`）で alg を決める版の `Verify` は、PS256 を通せない**（RSA の鍵は RS256 に決まる）。**ヘッダの alg を受けてよいと決めてから、その alg と鍵から検証鍵を作る**（OpenTouryo#664 の `JWS` を受ける版）
  **1 つの鍵を、複数の alg で受けていないか**（RFC 8725 §3.1 の MUST） — **鍵の種類しか見ず、1 つの RSA の鍵で RS256 と PS256 の両方を受けていた**（#552。`RT-552.*`）。**鍵の alg は、JWK の `alg` → 登録の `*_signing_alg` → 既定（FAPI の登録・CIBA の要求は PS256、ほかは RS256）の順で 1 つに決める**（`CmnEndpoints.IsTheKeyAlg`）。**同梱の鍵・テストの鍵の JWK の `alg` と、実際に署名する alg がそろっているか**も見る（FAPI の登録は、`RS256` と書いた鍵を PS256 で使っていた。自己テストの Request Object は、登録によらず PS256 だった）。**受ける側だけでなく、MPAS 自身の署名の鍵も見る** — **1 本の RSA の鍵で RS256〜PS512 の 6 つに署名し、`jwks_uri` には `alg`=RS256 の JWK 1 件だけを載せ、自分の出したトークンの検証も鍵の種類しか見ていなかった**（#571。`RT-571.*`。鍵は alg ごとに分け（`SigningKeys`）、検証は `JwsFactory.MatchJwkAlg` で JWK の `alg` と照らす。**鍵を設定していない alg は広告・登録・発行しない**）
  **受ける JWT ごとに、鍵の出どころ（列の `jwks`・`jwks_uri`）がそろっているか**も見る — **`client_assertion` は `jwks_uri` の鍵も見るのに、Request Object と CIBA の要求は列の鍵しか見なかった**（#408。`RT-408.1`・`.2`）。**JWT Bearer のグラントは、列の RSA の鍵だけで RS256 だけを受けていた**（#410。`RT-410.1`・`.2`）。**引き方は `CmnEndpoints.KeysFromJwksUri` の 1 か所**
  **検証に使う鍵の長さを見ているか** — **alg と鍵の種類だけを見ており、1024 ビットの RSA の鍵で署名した `client_assertion`・Request Object も通っていた**（RFC 7518 §3.3・§3.5、FAPI 2.0 Security Profile §5.4.1。#477。`RT-477.1`・`.2`）。**鍵の選び方は `CmnEndpoints.VerifyingJwsOf` の 1 か所**（種類と長さ）。**`jwks_uri` の鍵は登録の後に変わる**ので、登録のときではなく、検証のときに見る。
  **検証の鍵だけでなく、暗号化に使う鍵の長さも見ているか** — **#477 は検証の鍵だけを受け持ち、fapi2 の id_token を、登録の 1024 ビットの RSA の鍵のまま暗号化していた**（RFC 7518 §4.2・§4.3。#482。`RT-482.1`）。**短い鍵は認証に使えない**ので、**認証を別の鍵（EC・mTLS）で行う登録だけが当たる**（測るときは、認証を EC の鍵にする）。**暗号化せずに返して逃がさない**（暗号化を求める登録に、平文の id_token を返さない）
  **登録の鍵でない鍵（DPoP の証明のヘッダの `jwk`）も見ているか** — **#477 は登録の鍵だけを受け持ち、DPoP の証明の鍵の長さは、Open棟梁 の部品（`DPoPProof.Verify`）が見るまで（OpenTouryo#749）、どこも見ていなかった**（#490。`RT-490.1`）。**判定が Open棟梁 の部品に在るものは、DLL の更新で振る舞いが変わる**ので、更新の PR の「MPAS への影響」ごとに、測る RT が在るかを見る。**部品が例外で断るようになったら、MPAS が部品を直に呼ぶ所が、その例外をそのまま上げていないかも見る** — **OpenTouryo#816 で短い鍵の証明書が `ArgumentException` になり、ID 連携の上流の証明書の鍵は、コントローラが直に `new JWS_RS256_X509` を呼んでいた**（#573。`IdFederationJwks.KeyFromCertificate`・単体テスト `IdFederationKeyTests`。上流と `software_statement` の発行者の鍵の長さ（#554）は、判定を部品に任せた。**見るのは相手の鍵**（上流・発行者・クライアント）で、MPAS 自身の署名の鍵の設定の誤りは、部品の例外のままでよい）
- [ ] **応答の数値（`expires_in`・`interval` など）を、JSON の文字列にしていないか**（RFC 6749 §5.1「Numerical values are included as JSON numbers」）。
  **`Dictionary<string, string>` で応答を作ると、数値が文字列になる**（#294・#353。`RT-294.75`・`RT-353`）。
  **E2E の `JsonResponse.String` は数値も文字列にして返す**ので、型は `KindOf` で見る
  **クレームの値（`Claim.Value` は文字列）を応答にそのまま写すと、数値が文字列になる** — **照会（`/introspect`）の `exp`・`iat`・`nbf`（RFC 7662 §2.2 の整数の時刻）がそうだった**（#473。`RT-473.1`）。
  **形の判定（`ResponseShape`）の既知の不適合（`Known`）は、直したら外す**（外すと、すべてのテストの応答で判定が効く）。
- [ ] **`error_description` を、地域化したリソースから要求の言語で作っていないか**（RFC 6749 §5.2 は %x20-21 / %x23-5B / %x5D-7E の外の文字を禁じる）。**`Accept-Language: ja-JP` の要求で、トークン エンドポイントの説明が日本語になっていた**（#474。`RT-474.1`）。**RP へ返す説明は `ErrorDescriptions.Of` で地域化せずに引き、利用者に見せる画面だけ要求の言語にする**（`ErrorDescriptions.ForScreen`。`RT-474.2`）。**同じ説明を、RP へのリダイレクトとエラー画面の両方に使う口（認可エンドポイント）に気を付ける**
- [ ] **値の無いクレームを、空文字列・null で返していないか**（OIDC Core 1.0 §5.3.2。名前ごと省く）。
  **利用者の値をそのまま足すと、持っていない項目が `""` で出る**（#354。`RT-354.1`）。**`*_verified` も、値が無ければ出さない**。
  **受け付けているものを、Discovery で広告しているか**（逆に、広告して受けないものが無いか）— **`response_mode=jwt` を受けていたのに、`response_modes_supported` に載せていなかった**（JARM §2.3.4。#379。`RT-379.1`）。
  **応答の形（クエリ・フラグメント・JARM）ごとに、値の無いパラメタの扱いが揃っているか** — **クエリは省いていたが、JARM は要求に無い `state` を `"state": null` で載せていた**（#378。`RT-378.1`）
- [ ] **仕様が形を決めているクレームを、利用者の入力のまま出していないか。** **確かめ済みの `phone_number` は E.164 の形**（OIDC Core 1.0 §5.1 の MUST） — **電話番号の画面は入力をそのまま保存して出し、SMS は保存した値に `+` を付けて送っていた**ので、確かめが済む番号は `+` の無い形で出ていた（#479。`RT-479.1`・`.2`）。**形は保存の前（入力）でそろえ、送る側・出す側で付け足さない**（付け足す箇所が分かれると、保存の形が 1 つに決まらない）。**種データの利用者が値を持たないクレームは、通しで測れていない**（使い捨ての利用者で値を入れて測る）。**画面と通知に出す平文（CIBA の `binding_message`）に、制御文字を通していないか** — **NUL を含む `binding_message` を、PostgreSQL のストアだけ保管のところで 500 にし、ほかのストアは受けて認証デバイスへの通知に載せていた**（CIBA Core §7.1・§13。#523。`RT-523.1`。`invalid_binding_message` で断る）
- [ ] **広告していない（対応しない）パラメタを送られたとき、黙って無視していないか。** **`request`（値で渡す Request Object）を無視し、外側のパラメタで認可を続けていた**（OIDC Core 1.0 §6.1 は、対応しない OP に `request_not_supported` を求める。#446。`RT-446.1`）。
  **適合性テストは、広告に合わせて該当のモジュールを SKIPPED にする**ので、これでは見つからない（E2E で、断ることを測る）
- [ ] **仕様が「在れば確かめる」とするパラメタを、読まずに捨てていないか。** **認可エンドポイントは `id_token_hint` を読まず、ほかの OP の ID トークンや、別の利用者の ID トークンをヒントにした `prompt=none` にも、今の利用者の認可コードを返していた**（OIDC Core 1.0 §3.1.2.1・§3.1.2.2。#476。`RT-476.1`〜`.6`）。**`/end_session` だけが読んでいた**（同じパラメタを受ける口ごとに見る）。
  **適合性テストの `oidcc-id-token-hint` は、正しいヒントで成功することだけを測る**ので、PASSED でも気付けない（断ることを E2E で測る）。
  **Request Object（PAR・`/ros`）が在ると外側のパラメタを使わないので、預けた値も読む**（`RT-476.6`）。
  **利用者の照合は、受けた `sub` から利用者を引く向きにする**（`GetUserNameFromSub`）。**今の利用者から `sub` を作る向き（`GetSubForOIDC`）は、発行の記録を書く**ので、照合のためだけに呼ばない
- [ ] **同じ名前のパラメタの重ねを、認可要求を受けるすべての口（GET・POST・同意の送信・PAR）で断っているか**（RFC 6749 §3.1 の MUST NOT）。**POST の認可要求は #359 で断ったが、POST が送り返す先の GET の口は断らず、`redirect_uri` を 2 回付けると、登録した値が先なら 2 回目を捨てて code を返した**（#630。`RT-597.9`・`RT-630.*`。Keycloak の GHSA-wcvj-vpvw-9rr5 の型を当てて見つけた）。**モデル バインドとクエリの直の読み（`AuthZRequestQuery`）は、重ねの扱いが違いうる**ので、読む前に断る（`AuthorizeHasDuplicate`）。**重ねを測るテストは、元の要求に無い名前なら 2 つ足す**（1 つ足すだけでは重ねにならない）
- [ ] **`redirect_uri` へエラーを返す前に、利用者を認証しているか**（RFC 9700 §4.11.2 の MUST。`prompt=none` を除く）。**認可エンドポイントは、`redirect_uri` を照合した後に断る確かめ（`max_age` の形・プロファイルの必須など）で、サインインしているかを見ずに `redirect_uri` へエラーを返していた**ので、登録した正しい `redirect_uri` とわざと誤った要求で、利用者を攻撃者のサイトへ自動で送らせられた（#547。`RT-547.1`）。**先にサインインの画面へ送り、戻った同じ要求で断ってエラーを返す**（RFC 6749 §4.1.2.1 の RP へのエラーは保つ）。**`redirect_uri` へ返す口を足したら、未サインインの利用者で測る**（E2E の多くは、サインインしてから要求を送る）
- [ ] **`redirect_uri` が登録と一致しても、登録種別・経路が許さないスキームではないか**（暗号化しない接続へ応答しない）。**fapi2 はループバックでない http、fapi1 は https でないもの、Implicit はループバックでない http を、以前は登録との完全一致だけで通していた**（FAPI 2.0 SP §5.3.2.2・FAPI 1.0 Baseline §5.2.2 の 20・OIDC Core 1.0 §3.2.2.1。#478。`RT-478.1`〜`.3`）。**#478 は当時の原典に従い、ほかの登録の認可コード・Hybrid には当てなかったが、後の BCP（RFC 9700 §2.6）は登録種別・経路によらず禁じていた**（#546。`RT-546.1`）。**登録種別・経路ごとに規則を分けたら、後の BCP がまとめて決めていないかも見る**。**完全一致には、仕様が求める例外がある** — **ループバックの IP（`127.0.0.1`・`[::1]`）の http は、ポートを問わずに受ける**（RFC 8252 §7.3 の MUST。ポートまで完全一致させ、ネイティブ アプリを断っていた。#545。`RT-545.1`）。**例外は仕様の範囲だけにし（`localhost` は §8.3 が推奨しないので当てない）、ポートの外は正規化せずに比べる**（`http://127.0.0.1.evil.example/`・`http://127.0.0.1@evil.example/` を当てない。単体テスト `LoopbackRedirectUriTests`）。**登録では絞れない**（ネイティブ アプリのカスタム スキーム・後から変える登録種別）ので、**認可のとき（`CheckRedirectUri`）に断る。****エラーの返し先を決める処理（`ResolveErrorRedirectUri`）が、`response_type` を替えて照合し直す経路も見る** — **Implicit で断った http の `redirect_uri` に、`code` の照合で通ってエラーを返していた**（`RT-478.3`）。**種データの登録種別は `fapi1`**（`fapi_1` は、わざと既知でない値にした既存の種データ）
- [ ] **登録で受けた URL の中身を、確かめずに識別に使っていないか**（`sector_identifier_uri` は、中身に `redirect_uris` がすべて在ることを確かめてから、pairwise の Sector に使う。OIDC Registration 1.0 §5）。
  **以前は確かめずに受け、値を捨てていた**（#364。`RT-364.2`）。**受けた値を黙って捨てる**のも、利用者には「効いている」と読める
- [ ] **プロファイルが資源に求める応答のヘッダを付けているか**（FAPI 1.0 Baseline §6.2.1 の 11 の `x-fapi-interaction-id`）。
  **外から来た値をヘッダ・ログに返すなら、形を確かめているか**（UUID の形でなければ使わない。#384。`RT-384.1`）
- [ ] **仕様の「だけ」を「も」と読んでいないか**（FAPI 2.0 の `aud` は issuer だけ。#323）。登録の種別で規定が変わらないか。
  **プロファイルの強制を 1 つの登録種別に入れたら、ほかの種別の同じ規定も見る** — **S256 の PKCE を fapi2 には必須にした（#366）が、fapi1 の PAR（FAPI 1.0 Advanced §5.2.2 の 18）には入れていなかった**（#383。`RT-383.1`）。**原典が経路を限るなら、その経路だけにする**（fapi1 は PAR の要求だけ）。
  **逆に、プロファイルが一般の仕様より強く求めるものを、一般の規則のまま通していないか** — **OIDC Core では任意の `nonce` を、FAPI 1.0 Baseline は `openid` の要求に必須とする。fapi1 の `response_type=code` を `nonce` 無しで通していた**（#382。`RT-382.1`）。**CIBA Core では OPTIONAL の `binding_message` を、FAPI-CIBA は（一意の認可の文脈を確かめないなら）求める。fapi_ciba の登録の要求を `binding_message` 無しで受けていた**（FAPI-CIBA ID1 §5.2.2。#543。`RT-543.1`。無い・空白だけは `invalid_request`）。
  **`openid` の有無で、一般の規則が変わるところも見る** — **`redirect_uri` は `openid` の要求だけが必須（OIDC Core）で、`openid` の無い要求は登録が 1 件なら省けた（RFC 6749 §3.1.2.3）。FAPI はどちらも求めるのに、`openid` の無い fapi2 の PAR を `redirect_uri` 無しで受けていた**（#422。`RT-422.1`・`.2`。fapi1 は経路によらず）。
  **強制を足したら、同じ登録で別の理由の拒否を測っているテストが、新しい強制で先に断られて「通って」いないか**（**断る理由まで確かめる**）— **fapi1 に JARM を必須にすると、`RT-382.1` の `nonce` 無しの要求は JARM の確かめで先に断られ、理由を見ないテストは通ったままだった**（#381。`error_description` で理由を確かめるようにした）。**判定の前のほうに強制を足したら、後ろの判定を測っていたテストが届かなくなっていないか**も見る — **fapi2 に PAR を必須にすると（#497）、クエリの PKCE を測っていた `RT-366.3` は PAR の必須で先に断られ、PKCE を測らなくなった**（PKCE は PAR の口の `RT-366.1` で測る）。**プロファイルの必須を、登録の項目だけに任せていないか**（#429 と同じ型） — **fapi2 の登録でも、`require_pushed_authorization_requests` を立てなければ、PAR を使わない要求（平文のクエリ・`/ros`）に code を出していた**（FAPI 2.0 Security Profile §5.3.2.2 の 3。#497。`RT-497.1`。#496 の棚卸しで見つけた）。**fapi1 の登録の署名した Request Object（FAPI 1.0 Advanced §5.2.2 の 1）も同じで、`require_signed_request_object` を立てなければ、平文のクエリ・フォームだけの PAR に code を出していた**（#498。`RT-498.1`）。**経路を移すテストの部品は、満たす経路（`/ros`・PAR の `request`）でほかの確かめが働くこと（断る理由）まで見る**（`RT-383.1`）。
  **同じパラメタを、外（フォーム）と中（Request Object）の両方で見ているか** — **PAR はフォームの `request_uri` を断っていたが、Request Object の中の `request_uri` は見ていなかった**（RFC 9126 §2.1。#380。`RT-380.1`）。
  **同じ規定を、受ける口ごとに入れたか** — **Request Object の寿命の上限（60 分）を PAR・`/ros` の FAPI の登録には入れた（#336）が、CIBA の署名した要求には入れていなかった**（#388。`RT-388.1`）
- [ ] **受ける値が、口（エンドポイント）ごとの仕様で変わらないか。** **CIBA の口では、クライアント認証の `aud` に CIBA の URL も受ける**（CIBA Core 1.0 §7.1 の MUST）。
  **判定が口を問わず、トークン エンドポイントの URL と issuer だけを受けていた**（#371。`RT-371.1`〜`.3`）。
  **広げるなら、その口の分だけにする** — 使い捨てにしていない値（クライアント認証の JWT の `jti`）は、全部の口で受けると、別の口に流用できる
- [ ] **根拠の仕様が、後の RFC で更新・置き換えられていないか**（rfc-editor.org の「Updated by」）。
  **RFC 10070**（2026 年 11 月）**は、クライアント認証の `aud` を issuer の唯一の値に限り、トークン エンドポイントの URL を禁じ（§4）、PAR の口の URL を外した（§5）** —
  **#371 で RFC 9126 §2 に従って足した PAR の口の URL も、改訂で外れていた**（#398。`RT-398.1`・`RT-371.2`）。**#397 は改訂を確かめずに、置き換えられた節を根拠に起票した**。
  **適合性テスト（Conformance Suite）も、改訂より古い規定で確かめていることがある**（#397・#398）
- [ ] **クライアントが決めた URL へ OP が取りに行くとき、スキームだけでなく行き先のアドレスも見ているか**（内部のアドレス・リダイレクト・名前解決のやり直し）。
  **`jwks_uri`・`sector_identifier_uri` は、スキームしか見ていなかった**（#376。`RT-376.1`・`.2`、単体テスト `OutboundUrlPolicyTests`）。
  **共有の HttpClient（`OAuth2AndOIDCClient.HttpClient`）で取りに行かない** — ID 連携・自己テスト（localhost）も同じ HttpClient を使うので、絞れない。**`OutboundUrlPolicy.HttpClient` を使う。**
  **部品（Open棟梁）に HttpClient を渡すときは、静的プロパティではなく、呼び出しごとの引数で渡す** — **`jwks_uri` は、部品が共有の HttpClient で取りに行き、リダイレクトを追っていた。部品の静的プロパティ（OpenTouryo#707）はプロセス全体に効き、ID 連携の上流の `jwks_uri` まで絞ってしまう**（#405。OpenTouryo#718 の引数で渡す。`RT-405.1`）
  **取りに行く先は、登録した値に限る**（外部の `request_uri` は、登録の `request_uris` にあるものだけ。#374。`RT-374.2`）
- [ ] **OP が外へ出す要求に、時間と大きさの上限があるか。** **Open棟梁 の部品は要求ごとの上限を持たず、共有の HttpClient の設定に任せる** — **何も設定しておらず、.NET の既定（100 秒・上限なし）だった**（#375。`RT-375.1`）。**新しく HttpClient を作るなら、`OutboundHttpLimits` を掛ける。** **どの分類の要求かを決め、プロキシの組（`CreateProxy.For*`）とクライアント証明書を、その分類に合わせる** — **1 つの共有の HttpClient が内と外の宛先を兼ね、RP の口にも OP のクライアント証明書を出しえた**（#406。`13_CONFIGURATION.md` のマトリックス） **相手の証明書の失効を確かめるかを、その分類の設定で選べるか** — **どの HttpClient も失効を確かめず（.NET の既定）、失効した証明書の相手にも送っていた**（#618。要求先の分類ごとの設定 `CheckCertificateRevocationFor*`、既定は確かめない。単体テスト `OutboundCertificateRevocationTests`）。**新しく HttpClient を作るなら、`OutboundCertificateRevocation.Apply` で、その分類の設定を掛ける**（掛けないと、.NET のコード分析の CA5399 が出る） **リダイレクトを追わないか** — **共有の HttpClient（`Helper`）は既定の `AllowAutoRedirect = true` のままで、ID 連携の上流の Token の口が 307 を返すと、要求の本文（`client_secret`・認可コード）ごと転送の先へ送り直していた**（OWASP ASVS 5.0.0 15.3.2。#653。`RT-653.1`）。**Open棟梁 の部品（OpenTouryo#889）は、追った後に応答を断るだけ**なので、送り直しは HttpClient を作る側でしか止められない。**新しく HttpClient を作るなら `AllowAutoRedirect = false` にし、3xx の応答（部品は本文（多くは空）を返す）を、読めない応答として断る**（読み取りが null・例外で 500 にならないか。`RT-653.1` は読み取りの直しを外すと 500 で落ちる）
- [ ] **部品（Open棟梁）の検証の後に、同じクレームを自前でも確かめていないか。** **部品の規則が変わったら、自前の確かめも揃える** — **部品が `nbf` に時計のずれの許容幅（10 秒）を持った（OpenTouryo#689）のに、CIBA の自前の確かめは許容幅なしのままで、部品が受けた要求を断っていた**（#412。`RT-412.1`）。**OpenTouryo のアセンブリを更新するときは、PR の振る舞いの変化ごとに、MPAS の自前の確かめを grep する**
- [ ] **値が無いときに、検証を飛ばしていないか**（`nonce`・`aud`・署名など）
- [ ] **受ける JWT の `sub` を、主体と照らしているか**（RFC 8725 §3.8 の MUST）。**在ることだけを見て、値を捨てていないか** — **JWT Bearer のグラントは `assertion` の `sub` を照らさず、`someone-else` でもトークンを出していた**（#553。`RT-553.1`）。**MPAS はこのグラントをクライアント自身の資格として扱うので、`client_id`（= `iss`）だけを受ける**（RFC 7523 §3 の 2.B）
- [ ] **同じ鍵で署名する種類の違う JWT を、互いに流用させていないか**（RFC 8725 §2.8・§3.12）。**見分けられないなら、使い切りの記録を共有しているか** — **クライアント認証に使い切った `client_assertion` を、JWT Bearer のグラントの `assertion` として `exp` まで何度でも受けていた**（2 つの JWT は同じ鍵・同じ `iss`・`sub` で、`aud` の issuer も両方で通る。#550。`RT-550.1`）。**グラントの `assertion` も、`jti` が在れば同じ記録に書く**（`TryUseJwtBearerAssertionOnce`）
- [ ] **推測できない参照の値（`request_uri`・`refresh_token`・`device_code` など）を、128 ビット以上（SHOULD は 160 ビット）の暗号論的な乱数から作っているか**（RFC 6749 §10.10・RFC 9126 §2.2） — **`Guid.NewGuid()` 1 つ分は 122 ビットで、MUST に届かなかった**（#541。`RT-541.1`。**`RandomToken` を使う**）。**引く側の DB の照合が大文字小文字を区別しないなら、大文字小文字を区別する符号（base64url）では実効の強さが下がる**（SQL Server の既定の照合。base32 にした）。**外へ渡す値だけでなく、ブラウザ・上流に渡す値とストアの中の値も見る**（ASVS 5.0.0 11.5.1 は UUID を認めない） — **#541 の後も、OP のセッションの値・セッションの記録の識別子・SecurityStamp が UUID 1 つ、ID 連携で上流へ送る `nonce` が英数字 20 文字（約 119 ビット）だった**（#647。`RT-647.*`）。**値を部品に作らせているなら、部品の作り方を確かめる** — **net48 版の ASP.NET Identity 2 は SecurityStamp を `Guid.NewGuid()` で作る**（差し替える口が無いので、ストアの `SetSecurityStampAsync` で書く）
- [ ] **引き換えの値（`code`・`auth_req_id`・`device_code`）を、出したクライアントと照合してから、状態を返したり、記録を書き換え・消したりしているか。**
  **CIBA・Device は、照合の前に状態を返し、承認済みの記録と認可コードを消していた**ので、値を知る別のクライアントが先に引くと、正規のクライアントが結果を受け取れなかった（#387。`RT-387.1`・`.2`）。
  **トークンが出ないことだけでなく、正規のクライアントの続きが壊れないこと**まで見る
- [ ] **使い切りの値（預けた `request_uri` など）を、成功の応答だけでなく、`redirect_uri` へエラーを返す経路でも使い切りにしているか。**
  **成功の応答を作ったときだけ消しており、拒否（`access_denied`）や `prompt=none` のエラーの後も、期限まで同じ `request_uri` で認可をやり直せた**（RFC 9126 §4・§7.3。#420。`RT-413.2`・`RT-420.1`）。
  **逆に、RP へ何も返さないエラー画面とサインインの画面では消さない**（FAPI 2.0 Security Profile §5.3.2.2 NOTE 3。`RT-420.2`・`RT-413.1`）
- [ ] **仕様が 1 回だけと決めた JWT を、使い回させていないか。** **`client_assertion` の `jti` を記録しておらず、漏れた JWT で `exp` まで何度でも認証できた**（OIDC Core 1.0 §9 の MUST。#294 で RFC 7523 §3 の MAY だけを見て見送っていた。#472。`RT-472.1`・`.2`）。**一般の RFC が MAY でも、プロファイル（OIDC Core）が MUST にしていないかを見る。**
  **記録は、すべての確かめを終えてからにし、`iss` と組にする**（壊れた JWT・ほかのクライアントで `jti` を焼かせない）。**クレームの読み方を、部品の検証と揃える** — **Open棟梁 の `JwtAssertion` は `exp` を文字列の数字で書く**ので、数値だけを受けると、同梱の自己テストの `private_key_jwt` が通らなくなった（`CmnJwtToken.TryReadNumericDate`。`RT-472.2`）。
  **使い切りの値を消費する確かめより前に、やり直しを求める断り（`use_dpop_nonce`）を返しているか** — **PAR はクライアント認証で `client_assertion` を使い切ってから `use_dpop_nonce` を返していた**ので、nonce を入れて同じ `client_assertion` で送り直すと `invalid_client` になった（RFC 9449 §8。別モデルのレビューで見つかった。`RT-472.3`）。**先に断るときも、記録は最後のまま**にする（`CmnDPoP.PreVerify`。`RT-365.3`）。
  **使い切りの記録を、読んでから書いていないか。記録を持つ長さが、値の通る長さより短くないか** — **CIBA の署名した要求の `jti` は、Request Object のストアに相乗りし、読んでから書いていたので同時に送った同じ要求が両方とも通りえ（net10.0 で 8 本中 6 本）、鍵が `jti` だけでほかのクライアントの要求を塞げ、記録はストアの期限（300 秒）で消えたのに要求は最長 60 分通った**（#587。`RT-587.*`・単体テスト `CibaJtiLedgerTests`）。**記録は `UsedOnceProvider.TryRecord` の一度の書き込みで決め、鍵に発行者を含め、持つ期限は値の `exp` から作る**（`UsedOnceProvider.KeepUntil`）。**値の `exp` から記録の期限を作るなら、`exp` に上限があるか** — **`client_assertion`・JWT Bearer の `assertion` は `exp` に上限が無く、10 年後の `exp` も受け、送るたびに記録が `exp` まで溜まった**（`jti` の無い JWT Bearer の `assertion` は `exp` まで何度でも使えた。RFC 7523 §3 の MAY。Keycloak の GHSA-2935-2wfm-hhpv の型を当てて見つけた。#626。`RT-626.*`・単体テスト `AssertionLifetimeTests`）。**寿命は 60 分まで（`CmnEndpoints.IsWithinAssertionLifetime`）にし、記録を書く前に断る。** **上限を入れたら、同梱の部品・自己テストが作る値の寿命も見る**（自己テストの JWT Bearer は、アクセス トークンの寿命（既定 360 分）で作っていた）
- [ ] 失効したトークン・使用済みのコードを、受けていないか。
  **同時に来た要求で、2 回使えないか**（読んでから使用済みにするのではなく、**使用済みにできた 1 つだけが引き換える**。#332）。**引き換えの値だけでなく、預けた `request_uri` も同じ** — **認可応答を作り終えた時点で消していたが、消せたかを見ておらず、net10.0 版では同時に送った同じ `request_uri` に認可コードを 5〜8 回出していた**（RFC 9126 §4・§7.3。#520。`RT-520.1`。#483 の「同時に 2 回」で見つけた）。**消す API が、消せたかを返すか**を見る。**net48 版は同じセッションの要求を 1 つずつ処理するので、両版の通しでも net10.0 版でしか出ない**
  **再利用に気付いたら、その値から出したトークンを止めているか**（RFC 6749 §4.1.2 の SHOULD。refresh_token の失効も RFC 7009 §2.1）— **引き換えた認可コードの行を消していたので、再利用に気付けず、1 回目のトークンが期限まで使えた**（#421。`RT-421.1`〜`.6`）。**使用済みの行を消すと、再利用の検知もできなくなる。** **止めるのは、出したクライアントが再び出したときだけ**（別のクライアントが出しただけで止めると、値を知る者が正規の利用者のトークンを止められる。`RT-421.3`）。**PKCE・DPoP の確かめで断る要求では止めない**（`RT-421.6`）
- [ ] **出すトークンを、受け取ったクライアントが使えるか**（出す側と使う側の条件がそろっているか）。**秘密を持たないクライアント（PKCE で引き換える）に `refresh_token` を出していたが、更新は資格情報の認証を必須にしていたので、使えなかった**（RFC 6749 §6 は、公開クライアントには更新での認証を求めない。#506。`RT-506.*`。OpenTouryo の、部品を使わない SPA の E2E で見つかった）。**公開クライアントに使わせるなら、入れ替えか送信者の縛りで守る**（RFC 9700 §4.14.2）。**「秘密を持たない」は、方法の登録だけで決めない**（方法が空でも秘密か鍵を持てば、コンフィデンシャル）。**出す・使う・失効させる、のすべての口で、公開クライアントの扱いがそろっているか** — **#506 で更新を受けた後も、`/revoke` はクライアント認証を必須にしており、公開クライアントは自分のトークンを失効できなかった**（RFC 7009 §5。#508。`RT-508.*`）。**PAR の口も同じで、公開クライアントを `invalid_client` で断っていた**ので、PAR を既定で使うライブラリがサインインできなかった（RFC 9126 §2。#507。`RT-507.*`。OpenTouryo の、部品を使わない CLI の E2E で見つかった）。**認証を求めない口では、証明を何で決めるか（PAR は預ける要求の PKCE）を、引き換えのときの表とそろえる**。**口を開いたら、Discovery の `*_auth_methods_supported` の広告もそろえる**（`RT-294.49`）
  **認証を求めない口を開いたら、その口が使う保管に上限があるか** — **秘密を持たないクライアントの PAR を開いた（#507）後も、預ける要求の数に上限が無く、保管（`mem` ならプロセスのメモリ）を使い切らせられた**（#511。`RT-511.1`）。**同じ保管に別の記録（CIBA の使い切りの `jti`）を置くなら、上限で別の記録まで断らない**（キーで分けて数える）。**口ごとのレート制限の対象に、預ける口がすべて入っているか**も見る（`/ros` が入っていなかった）
- [ ] **プロファイルが値の上限を決めているのに、登録種別によらない 1 つの設定だけで決めていないか。** **認可コードの寿命は設定の 1 つ（既定 600 秒）で、FAPI 2.0 の登録にも 600 秒のコードを出していた**（FAPI 2.0 Security Profile §5.3.2.1 の 11 は最大 60 秒。#471。`RT-471.1`）。**上限は、その登録に出すときに当てる**（設定を縮めると、ほかの登録まで短くなる）。**同じ仕組みを使うほかの経路に当てないか**も見る — **CIBA は利用者の承認の前に内部の認可コードを作る**ので、60 秒を当てると承認を待つ間に切れる。**SQL Server の作成時刻の列は `smalldatetime`（分の精度）** なので、秒の上限は列ではなく値の中に持たせる。**期限を足したら、再利用の検知（#421）より先に断っていないか**も見る — **寿命で先に断ると、寿命を過ぎた後の再利用で 1 回目のトークンを失効させられない。引き換えの前の確かめ（PKCE・DPoP の読み口）で断っても同じ**（別モデルのレビューと `RT-471.1` で見つかった）
- [ ] **預けた値から作り直すトークン（refresh_token での更新）に、今の登録を当て直しているか。** **更新は、預けた payload の scope のままアクセス トークンを作っていた**ので、登録の scope を狭めても、それより前に出した refresh_token から、外した scope のアクセス トークンを作り続けられた（ほかのグラントは発行のときに `Helper.FilterSupportedScopes(scopes, client_id)` で絞る。Keycloak の GHSA-895x-rfqp-jh5c の型を当てて見つけた。#627。`RT-627.*`）。**絞るのは作るアクセス トークンだけで、入れ替えて出す新しい refresh_token には元の範囲を預ける**（RFC 6749 §6 の MUST）。**絞った結果が空なら `invalid_grant`**（消費した後で断るので、その refresh_token はもう使えない。要求に scope は無いので `invalid_scope` ではない）。**同じ payload から中身を返す照会（`/introspect`）も、更新と同じ範囲にそろえる**（`CmnEndpoints.NarrowScopeOfRefreshToken`）。**更新の要求の `scope`（RFC 6749 §6 の OPTIONAL）を読んでいるか** — **以前は読まず、狭めたアクセス トークンを求める RP が狭められず、元の範囲の外を求める要求も元の範囲で通していた**（#632。`RT-632.*`）。**元の範囲の外（大文字小文字だけ違うものを含む）は `invalid_scope` で、refresh_token を消費する前に断る**（入れ替える登録で、直せば通る要求が refresh_token を失わせない）。**狭めるのはアクセス トークンだけ**（`CmnEndpoints.CheckRequestedScopeOfRefreshToken`・`RestrictScopeToRequested`）
- [ ] **使うたびに作り直す値（入れ替える refresh_token）の期限が、作り直すたびに延びていないか**（ASVS 5.0.0 10.4.8 の絶対の期限）。**行ごとの期限（作った時刻から）だけでは、使われない期間の期限（スライディング）にしかならない** — **入れ替える登録の refresh_token は、14 日の内に更新を続ければ、いつまでも使えた**（#556。`RT-556.1`・単体テスト `RefreshTokenAbsoluteExpiryTests`）。**一族の最初の発行の時刻を引き継ぎ、そこから数える。** **引き継ぐ値を預ける値（payload）に書くなら、読むときに外し、作るトークンに載せない**。**期限の判定は、再利用の検知（#421）の後に置く**

### SAML2（`SamlProviders`）

- [ ] 署名の対象と、消費する要素の一致（XSW）
- [ ] **`<Response>` を HTTP-Redirect で返していないか**（SAML Profiles §4.1.2 の手順 5 の MUST NOT。応答は POST だけ）。**要求の `ProtocolBinding` に従い、無ければ Redirect で返していた**（#445。`RT-445.1`）。**SP の役で出す要求も、応答に Redirect を求めていないか**（ID 連携・自己テスト）
- [ ] **要求が求めた認証のし直し（`ForceAuthn="true"`）を、読んでいるか**（SAML Core 3.4.1・SAML Profiles §4.1.3.4）。**IdP の役は読まず、今のセッションのまま Assertion を返していた**（#535。`RT-535.*`。OIDC の `prompt=login` と同じ型）。**再認証の印は、利用者がサインアウトしていると分かっているときだけ残す** — **SP のサイトからの POST には認証 Cookie が付かない**ので、そこで「未サインイン」と見て印を残すと、サインイン済みの利用者が再認証なしに通る（`RT-535.4`。HttpClient の E2E では、POST の応答が書いた Cookie をすべて写して測る。1 つだけ写すと気付けない）
- [ ] **要求が求めた受け身の認証（`IsPassive="true"`）を、読んでいるか**（SAML Core 3.4.1）。**IdP の役は読まず、未サインインの利用者をサインインの画面へ送っていた**（#536。`RT-536.*`。OIDC の `prompt=none` と同じ型）。**画面を出さずに認証できないなら、エラーの応答を返す**（`ForceAuthn` も付いていれば、サインイン済みでも断る）。**別のサイトからの POST では未サインインと決めない**（認証 Cookie が付かない。続きの口で決める）
- [ ] **要求が求めた NameID の形式（`NameIDPolicy`）を、作れない形式まで受けていないか**（SAML Core 3.4.1.1）。**IdP の役は、知らない形式・`encrypted`・`transient` を `unspecified` に倒して Success を返していた**（#538。`RT-538.1`）。**作れない形式は、ほかの形式に倒さずに断る** — **`transient` は、変わらない識別子を transient の形式として返していた**（列挙の値が在っても、作る処理が在るとは限らない）
- [ ] **要求が名指しした利用者（`Subject`）を、今の利用者と照らしているか**（SAML Core 3.4.1.4・SAML Profiles §4.1.4.1）。**IdP の役は要求の `Subject` を読まず、別の利用者を名指しした要求にも、今の利用者の Assertion を返していた**（#537。`RT-537.1`。#484 の要求の一覧で見つけた。OIDC の `id_token_hint`（#476）と同じ型）。**照らすのは値と `Format`**（強い一致。3.3.4）で、**照らせない名指し（修飾子・`EncryptedID`）は一致と見なさない**
- [ ] リプレイ（`InResponseTo`・`ID`）、`Audience`、有効期限（`NotBefore` / `NotOnOrAfter`）。**SP の役で、使った応答の記録をサーバの側に残しているか**（SAML Profiles §4.1.4.5） — **ID 連携の ACS は、開始の状態の Cookie をブラウザから消すだけで、写した Cookie と応答の組を、Cookie の期限まで何度でも受けていた**（#533。`RT-533.1`）。**ブラウザから消すことは、使い切りの記録にならない。** **記録は検証に通った後に書き、記録できなければ断る**（`IdFederationSaml2Replay`。送った要求の ID を記録する）。**応答を書き換えるテストは、送り直しを Cookie ごと別のブラウザに写して測る**（同じブラウザでは、Cookie が消えているので測れない）
- [ ] **未サインインの利用者への要求で、サインインの後に要求が残るか。** **HTTP-POST Binding の要求は本文に在り、サインインの戻り先（パスとクエリ）に残らない** — **クラスの `[Authorize]` に任せていたので、サインインの後に要求が消えていた**（#448。`RT-448.1`）。**E2E の SAML のテストは、先にサインインしてから要求を送っていた**ので気付けなかった。**預けるなら、確かめてから預け、引き出したら確かめ直し、1 回だけ使う**
- [ ] **広告（メタデータ）と振る舞いが揃っているか**（`WantAuthnRequestsSigned="true"` を広告しながら、鍵を登録していない SP の署名の無い要求を通していた。#400。`RT-400.1`）。**テストが「通る」前提に頼っていないか**（要求を直に送る E2E の多くが、署名の無い要求を送っていた）
- [ ] **Redirect Binding の送り先の URL にクエリ文字列をつなぐとき、送り先が既にクエリを持っていないか**（SAML Bindings §3.4.4.1。**常に `?` でつないでいた**。#393。`AppendQueryTests`）。**同じ組み立てが、ID 連携の要求と IdP の役の応答の両方にあった**
- [ ] **応答を返す先（ACS URL）を、自動送信の form の action に出す前に、http・https の絶対 URI に絞っているか**（仕様の求めではなく、MPAS の設計。OIDC の form_post の #433 と同じ）。**IdP の役は、登録した ACS URL のスキームを見ずに `PostBinding.cshtml` の `<form action>` に出し、管理画面も長さしか見ていなかった**ので、`javascript:` の ACS URL を登録した SP にサインインした利用者の画面で、IdP のオリジンのスクリプトが動きえた（Keycloak の GHSA-8rmm-gm28-pj8q・GHSA-3p62-6fjh-3p5h の型を当てて見つけた。#625。`RT-625.1`・`.2`。**OIDC の form_post は #433 で塞いでいた** — **同じ形の画面（自動送信の form）を、プロトコルごとに見る**）。**応答の側（`CmnEndpoints.CreateSamlResponse`）と登録の側（`AcsUrlList`）の両方で絞る**（設定ファイルのクライアントと前からある登録は画面を通らない）
- [ ] **`Audience` は SP の entityID か**（SAML Profiles §4.1.4.2）。**ACS URL を入れていた・ACS URL と照合していた**（#389。`RT-389.1`）。**IdP の役で入れる値と、SP の役で照合する値を、両方そろえて変える**（片方だけ変えると、自己テスト・ID 連携が通らない）
- [ ] **SP の役で送る署名した要求に、送り先の `Destination` を入れているか**（SAML Bindings §3.4.5.2・§3.5.5.2 の MUST）。
  **自己テストと ID 連携の `AuthnRequest` に入れていなかった**（Open棟梁 の従来の版。OpenTouryo#693 で `[Obsolete]`。#391。`RT-391.1`・`SA-6.1`）。
  **IdP の役で受けた要求の `Destination` を、受けた口の URL と照合しているか**（在れば照合し、違えば捨てる。SAML Core 3.2.1。署名した要求には必須）。
  **送る側だけ直して、受ける側を照合していなかった**（#392。`RT-392.1`・`.2`）。
  **OpenTouryo のアセンブリを更新したら、`CS0618`（`[Obsolete]`）の警告が増えていないかを見る** — **入れ替えで増えた警告は、上流が直し方を示している**
- [ ] **Open棟梁 の部品の更新で、受ける要求の範囲が広がったら、広がった分を E2E で測っているか** — **OpenTouryo#763 で AuthnRequest の `NameIDPolicy` が任意になり（SAML Core 3.4.1）、IdP は無い要求に `unspecified` で応答するようになったが、その要求を送るテストが無く、通しが通っても変化を測れていなかった**（#510。`RT-510.1`）。**部品の更新の PR の「MPAS への影響」ごとに、変わる振る舞いを踏むテストが在るかを見る**（断る側だけでなく、受ける側も）。**部品が入れた上限を測るときは、サイトの前段の上限より先に、部品まで届くかを見る** — **OpenTouryo#863 の Redirect の展開の上限（256 KB）は、net48 版（IIS Express）の応答の口では、クエリ文字列の長さの上限（既定 2048 バイト）が先に効き、部品まで届かなかった**（HTTP 404.15。#635。`RT-635.2`・`.3`）。**届かない版では理由を観測にし、部品の上限は届く版で測る**（断った理由を確かめないと、前段で断られたのを部品の上限と取り違える）
  **部品の更新で直った不適合は、観測を検証に上げ、MPAS の側の追随（理由の表示・新しい引数）もそろえる** — **OpenTouryo#792 で SP の役が `Destination` を照らすようになったが、理由の表示（`CmnSaml2Response.ReasonOf`）に場合が無く、「署名が不正」と出るところだった。OpenTouryo#794 で 2 段目の状態コードを書けるようになり、#536〜#538 の応答に足した**（#539。`RT-539.*`）。**新しい理由（`Reasons` の値）が増えたら、`switch` の `default` に落ちていないかを見る**（OpenTouryo#798 の `NotBearer`・`ConditionIndeterminate` も落ちていた。#573。`RT-573.1`）。
  **同梱の上流（MPAS）が作らない形は、テストの側で作る** — **OpenTouryo#769・#777 で SP の役が `Assertion` だけを署名した応答・`Response` の `Issuer` が無い応答を受けるようになり、OpenTouryo#770 で DTD を含む XML を断るようになったが、上流の MPAS は `Response` だけを署名して `Issuer` も入れるので、通しは広がった分を踏まなかった**（#529。`RT-529.*`。`Saml2XmlSigner` で署名し直す）。**受ける側を広げたら、広げた分の断る側（署名の外の値の食い違い・署名の無い `Assertion` の挿し込み）も測る**
- [ ] **応答に入れる値のうち、外（要求を送る側・利用者）が決められるものの形を確かめているか。** **部品は値を文字列の置換で埋め込む**（Open棟梁 の `SAML2Bindings.CreateResponse`・`CreateAssertion`）。
  **要求の `ID`（`InResponseTo`）と、EmailAddress の形式の NameID（利用者のメアド）で、署名する応答の構造を変えられた**（#390。`RT-390.1`〜`.3`）。
  **要求から取った値は、署名の検証に失敗したエラー応答にも入る**ので、鍵を登録した SP でも当たる

### Web のセキュリティ（`Controllers`）

- [ ] CSRF（状態を変える要求）、同意の確認を飛ばせないか。**記録した同意で同意の画面を飛ばすのは、身元を確かめられるクライアントだけか**（ASVS 5.0.0 10.7.1・RFC 6749 §10.2） — **秘密を持たないクライアントでも、記録した同意で飛ばし、`prompt=none` に認可コードを返していた**ので、ほかのアプリが `redirect_uri` を横取りして始めた認可にも、利用者の関与なしに応じた（PKCE は攻撃者が作るので防げない。#555。`RT-555.1`）。**秘密を持たないかは `CmnEndpoints.IsClientWithoutCredentials`（#506 の判定）で決める**。**同意を飛ばす経路を足したら、秘密を持たないクライアントで測る**
- [ ] **利用者とやり取りする画面を、ほかのサイトの枠に入れさせないか**（`X-Frame-Options`・CSP の `frame-ancestors`。OIDC Core 1.0 §3.1.2.3）。
  **部品の既定に頼っていないか** — **ASP.NET Core の偽造防止の部品は、Cookie を新しく作った応答にだけ `X-Frame-Options` を付ける**ので、**サインインの画面には付いても、その後の同意の画面には付いていなかった**（net48 の部品も、偽造防止のトークンを出す画面だけ）。**両版のグローバルなフィルタ（`FrameOptionsFilter`）で付ける**（#475。`RT-475.1`・`.2`）。
  **ただし、枠の中で使う画面（form_post の応答の画面。RP が枠の中で `prompt=none` を送って受ける）には付けない**（`RT-475.3`・`RT-457.3`）。**サインインの画面だけを測るテストでは気付けない**（サインインの後の画面で測る）
- [ ] **ブラウザ向けのセキュリティ ヘッダ（HSTS・CSP・`nosniff`・`Referrer-Policy`）を、画面だけでなく、すべての応答（API・静的ファイル・エラー）に付けているか**（OWASP ASVS 5.0.0 3.4）。**以前は画面（MVC のアクション）に `frame-ancestors` だけを付け、`nosniff`・`Referrer-Policy` はどこにも無く、HSTS は net10.0 が開発環境でないときだけ 30 日だった**（#565。`RT-565.*`・単体テスト `SecurityHeadersTests`）。**付けるのは `SecurityHeaders` の 1 か所**（net10.0 はミドルウェア、net48 は HTTP モジュール `SecurityHeadersModule`）。**net48 で全応答に付けるなら `Global.asax` のイベントでは足りない** — **静的ファイルの応答では発生せず、`RT-565.1` が落ちた**（`preCondition` の無いモジュールにする）。**MVC のフィルタだけで付けるヘッダは、静的ファイル・API に付かない。** **HSTS はループバックに付けないので、E2E（localhost）では付く側を測れない**（単体テストで測る）
- [ ] **画面に、インラインのスクリプト・`on*` 属性・`javascript:` の URL を足していないか**（CSP の `script-src 'self'`。OWASP ASVS 5.0.0 3.4.3）。**足すと、ブラウザでは黙って動かなくなる**（HttpClient の E2E は画面のスクリプトを動かさない）。**以前は、両版の画面がインラインのスクリプトを使っていたので、CSP でスクリプトの出どころを絞れなかった**（#576。`RT-576.*`・単体テスト `ViewScriptPolicyTests`）。**スクリプトは外のファイルに置き、サーバの値は `data-*` 属性で渡す。** **`on*` 属性は HTML の属性だけでなく、HTML ヘルパの属性のオブジェクト（`new { onsubmit = "…" }`）からも出る** — **#576 の 1 回目の書き換えは HTML の属性だけを探し、フォームの `onsubmit`（83 か所）を見落とした**（ブラウザのコンソールの CSP の違反で見つかった）。**Open棟梁 の雛形の JS の、文字列を渡す `setTimeout` も動かない**（OpenTouryo#832）
- [ ] **Cookie に `Secure`・`HttpOnly`・`__Host-` の接頭辞を付け、認証 Cookie の `SameSite` を決めているか**（OWASP ASVS 5.0.0 3.3）。**接頭辞はどの Cookie にも無く、`Secure` は雛形で強制せず（net10.0 は要求に合わせた）、net48 の認証 Cookie に `SameSite`、`auth_time` の Cookie に `HttpOnly` が無かった**（#566。`RT-566.1`・`.2`）。**Cookie の名前は `Config.PrefixedCookieName` に通す**（`Secure` を強制する配備で `__Host-` を付ける）。**`__Host-` は `Path=/` でなければブラウザが捨てる**ので、パスを決める部品（net10.0 の枠組みの Cookie は、既定でアプリのパス）を `/` にそろえる。**部品が名前を決める Cookie（net48 の `UseExternalSignInCookie` など）は、名前と `Secure` を指定できる形に置き換える**。**`Secure` を要求のスキームで決めていないか** — **net48 の `HttpCookie` に `Secure` を明示すると `<httpCookies requireSSL>` の既定を上書きする**ので、プッシュの 2FA の試みの Cookie（`IsSecureConnection`）は、前段で TLS を終端すると `Secure` の無い `__Host-` の Cookie になるところだった（別モデルのレビューで見つかった。`Config.CookieSecureRequired` も見る）。**HttpClient の E2E は `Secure` も接頭辞も見ない**ので、`Set-Cookie` の属性を測る（`RT-566.1` はサインインの流れの Cookie だけを測る。**Cookie を足したら、その流れでも測る**）
- [ ] オープン リダイレクト、認可の確認（他人の資源に触れないか）
- [ ] **画面に欄の無い項目を、フォームから束ねていないか**（OWASP ASVS 5.0.0 8.2.3）。**更新の分岐で現行の行から持ち越していても、作成の分岐には持ち越す行が無い** — **クライアントの登録の画面は、作成の POST に足した `registration_access_token` のハッシュと EC の公開鍵を、フォームの値のまま保管した**ので、自分で決めたトークンで、動的登録を通らずにその登録の管理の API（RFC 7592）を使えた（#648。`RT-648.4`）。**欄の無い項目は、作成でも更新でも、束ねた後にサーバの側の値で上書きする**（`sector_identifier_uri`・`request_uris` と同じ。#364・#374）。**テストの部品が欄の無い項目を送って前提を作っていないか**も見る（`RT-482.1` は、画面の POST に EC の鍵を足して登録していた）
- [ ] **メール・通知・外へ出す絶対 URL を、要求の `Host` から作っていないか**（Host header poisoning）。**パスワードのリセット・メアドの確認のメールのリンクを `Url.Action(…, protocol: 要求のスキーム)` で作っていた**ので、`Host` を偽った「パスワードの失念」の要求で、**本人に届くリセットのリンク（トークン付き）が、偽ったホストを指した**（net10.0 版。Keycloak の GHSA-959q-32g8-vvp7 の型を当てて見つけた。#624。`RT-624.*`）。**リンクは設定のサイトの URL（`OAuth2AuthorizationServerEndpointsRootURI`）から作る**（`MailLink`。仮想ディレクトリを重ねない）。**設定が空でも、要求の `Host` へ戻さない**（送らずにログに残す）。**HttpClient の E2E は `Host` を偽れる**が、**net48 版（IIS Express）は、バインドに無いホスト名を前段で断る**ので、偽った `Host` ではサイトまで届かない（net10.0 版で測る）
- [ ] **サインアウトで、サーバの側でもセッションを終えているか**（OWASP ASVS 5.0.0 7.4.1）。**認証 Cookie は自己完結のチケット**なので、**Cookie を消すだけでは、写した Cookie がサインアウトの後も通る** — **`/Account/Logout`・`/end_session` は Cookie を消すだけだった**（#559。`RT-559.1`・`.2`）。**#559 では SecurityStamp を変えて古いチケットを断った**が、同じ利用者のほかの端末のセッションと refresh_token まで終えた。**#579 で、セッションをサーバの側で記録し（`UserSessionProvider`。チケットが記録の識別子を持つ）、要求のたびに記録が在るかを確かめ、サインアウトではその端末の記録だけを消すようにした**（`RT-559.1`・`.2`。人の判断）。**記録は、認証 Cookie を消す事象（net10.0 の `OnSigningOut`・net48 の `OnResponseSignOut`）で消す**ので、サインアウトする口を足しても通る。**サインアウトする口が、認証 Cookie を消す事象を通らない消し方（Cookie を直に消す）をしていないか**を見る。**記録を読めないときは通さない。** **サインインし直す口（`ReSignInAsync`）を足したら、いまの記録を引き継ぐ**（引き継がないと、記録が増え、終えた端末の識別子で作り直す）。**サインアウトせずにサインインし直したら、そのブラウザの前の記録を消す**（一覧に使えない記録が残り、同時に持てる数にも数えられていた。別モデルのレビューで見つかった。`RT-579.7`）。**form の中の行ごとの送信ボタンと入力欄を同じ form に置くなら、暗黙の送信（入力欄で Enter）で最初の送信ボタンが押されることを見る**（`RT-579.1`）。**セッションを終える操作（利用者の一覧）は、終える前に今のパスワードを確かめる**（ASVS 5.0.0 7.5.2。`RT-579.5`）。**画面に記録の識別子を出さない**（チケットに書く値。指紋 `HandleOf` を出し、その利用者の記録の中だけで引く。`RT-579.4`）。 **E2E でサインアウトするテストは、使い捨ての利用者（`ThrowawayUser`）で回す**（共有のテスト利用者のほかのセッションが切れる）
- [ ] **状態を変える要求（サインアウトなど）を、GET で受けていないか**（OWASP ASVS 5.0.0 3.5.3）。**`/Account/Logout` は GET でサインアウトしていた**ので、ほかのサイトが利用者をこの URL へ遷移させるだけで、#559 の後は利用者のすべての端末のセッションが終わった（#568。`RT-568.1`）。**偽造防止のトークン付きの POST だけで受け、GET は確認の画面にする**（`/end_session` の GET は RP-Initiated Logout 1.0 §2 が求めるので、`id_token_hint` が無ければ確かめる）。**状態を変える口の影響を広げたら（#559）、その口のメソッドも見る。** E2E でサインアウトするときは `IdPClient.SignOutAsync`
- [ ] **認証の要素を足す・消す操作（2FA の有効化・無効化、パスキー・認証アプリの登録・削除）で、今のパスワードを確かめ、SecurityStamp を変えているか**（OWASP ASVS 5.0.0 7.5.1・7.4.3）。**無効化はパスワードを確かめていた（#294）が、有効化とパスキーの削除はセッションだけで通り、パスキーの登録・削除では SecurityStamp が変わらず、ほかのセッションが残っていた**（#568。`RT-568.2`・`.3`）。**片方の向き（無効化）だけ直して、もう片方（有効化）を残していないか**も見る。**パスワードを確かめると `auth_time` を書く**ので、管理画面の操作で `auth_time` を新しくしないことを測るテスト（`RT-294.63`）は、資格情報を確かめない操作で測る。**レイアウトに form を足したら、画面の最初の form を送る E2E の部品（`Html.FormAttribute`）が、その form を取らないか**も見る（#568 の区切り 1 のサインアウトの form で、認証アプリの登録がサインアウトになった）
- [ ] **利用者がパスワードを決める口のすべて（登録・変更・追加・リセット、管理者とテスト利用者の作成）で、よく使われるパスワードと文脈に固有の語を照らしているか**（OWASP ASVS 5.0.0 6.2.4・6.2.11）。**以前はどの口も照らさず、雛形は代わりに文字の組み合わせ（記号・数字・小文字・大文字）を課していた**ので、`P@ssw0rd` も、利用者名を含むパスワードも通った（6.2.5 は組み合わせの規則を禁じる。#567。`RT-567.*`）。**net48 の ASP.NET Identity 2 の `PasswordValidator` には利用者が渡らない**ので、利用者名と照らすなら `ApplicationUserManager.UpdatePassword` で照らす（net10.0 は `IPasswordValidator`）。**パスワードを決める口を足したら、`UserManager` の口（`CreateAsync`・`ChangePasswordAsync`・`AddPasswordAsync`・`ResetPasswordAsync`）を通すか、`PasswordDenyList.Check` を呼ぶ**。**規則を緩めたら、雛形の穴埋めの値（`[...]`）が規則に通るようにならないか**も見る（#567 は、`[...]` のままの `AdministratorPWD`・`TestUserPWD` で管理者・テスト利用者を作らないようにした）
- [ ] **サインインのセッションに、絶対の上限があるか。資格情報を確かめずにサインインし直す口（管理画面の `ReSignInAsync`）で、上限を数え直していないか**（OWASP ASVS 5.0.0 7.3.2）。**以前は、認証 Cookie がスライドで延び続け、使い続ける限りサインインしたままだった**（#568。`RT-568.5`・単体テスト `SessionLifetimeTests`）。**サインインした時刻は、認証のチケットの中に置く**（`SessionLifetime`。別の Cookie（`auth_time`）は利用者に結び付いておらず、写した認証 Cookie と組み合わせられる）。**サインインし直す口を足したら、時刻を引き継ぐか（資格情報を確かめないなら引き継ぐ）を決める**
- [ ] **登録で受けた URL（`logo_uri`・`policy_uri`・`tos_uri` など）を画面に出すとき、スキームを絞ったか。** **登録は絶対 URI であることしか見ていない**ので、`javascript:`・`data:` も入る — **出す側で https の絶対 URI（利用者情報 `user:pw@` の無いもの）だけにする**（#427。`ClientDisplay`・`RT-427.3`）。**外から入れられる値（サインインの画面の `ReturnUrl`）でクライアントを引くなら、同じサイトの相対パスに限る**（`//host` を通さない）。
  **登録で受けられる URL を増やしたら、それを出す画面を探す** — **#426 で `post_logout_redirect_uris` を動的登録で受けるようにしたら、Front-Channel Logout の画面が、進む先としてリンクと `meta refresh` に出していた**（登録は絶対 URI であることしか見ていなかった）。**登録で https に限り、画面でも http・https か同じサイトの相対パスに絞った**（`FrontChannelLogout.ToContinueUrl`・`RT-426.3`。別モデルのレビューで見つかった）。
  **スキームを絞れない登録項目は、出す画面（シンク）で絞る** — **`redirect_uris` はネイティブ アプリのカスタム スキーム（RFC 8252）やループバック http を正当に含む**ので登録では一律に絞れないが、**`response_mode=form_post` の画面はその値を `<form action>` に出して `onload` で自動 submit する**ので、`javascript:` を登録したクライアントで OP のオリジンのスクリプトが動いた（#433。`CreateAuthorizationResponse` が http・https のときだけ form_post を返すようにした。`RT-433`。`#426` の横展開）
- [ ] **利用者とやり取りする画面（サインイン・同意）が、第三者のオリジンのスクリプト・スタイルを読んでいないか**（RFC 9700 §4.2.4）。**サインインの画面と WebAuthn の登録の画面は、第三者の CDN から SweetAlert（版を固定しない）・popper.js を SRI なしで読んでいた**ので、CDN かパッケージが乗っ取られると、パスワードを入れる画面で第三者のスクリプトがサイトのオリジンで動いた（#548。`RT-548.1`）。**部品はリポジトリで持つか、依存を外す**（#548 は外した）。**ダイアログなどの部品を外したら、ブラウザで流れを通す**（HttpClient の E2E は画面のスクリプトを通らない。`RT-548.2`。WebAuthn は仮想の認証器で通せる）
- [ ] **画面のスクリプトが、外から来た値（URL のフラグメント・クエリ・応答）を HTML として書いていないか**（`innerHTML`・jQuery の `.html()`。ASVS 5.0.0 3.2.2）。**Razor の符号化はサーバで出す値にしか効かない** — **自己テストの Implicit の画面は、URL のフラグメントを `JSON.stringify` して `innerHTML` に書いており、フラグメントに入れたタグで OP のオリジンのスクリプトが動いた**（`JSON.stringify` は `<` を逃がさない。#558。`RT-558.1`）。**`textContent` で書く。** **テスト用の画面も、OP と同じオリジンに在れば同じ**（`IsLockedDownTestEndpoints` を閉じない配備では開いている）。**HttpClient の E2E はフラグメントを送らずスクリプトも動かさない**ので、ブラウザで測る
- [ ] **認証の強さを、要求（ブラウザ）が送った値で決めていないか**（OWASP ASVS 5.0.0 6.3.4）。**WebAuthn のサインインは、要求の `userVerification` をそのまま options に使い、`discouraged` を送れば、利用者の確認（PIN・生体）の無い assertion でサインインできた**（パスキーのサインインは 2FA を通らないので 1 要素。#561。`RT-561.*`・単体テスト `WebAuthnAssertionTests`）。**サーバの側で required に決める**（`WebAuthnHelper.UserVerification`）。**登録も同じにする**（サインインに使えない認証器を登録させない）
- [ ] **ID 連携で、RP が求めた再認証を上流へ伝え、上流の認証時刻を確かめているか**（OIDC Core 1.0 §2・OWASP ASVS 5.0.0 6.8.4）。**RP の `prompt=login`・`max_age` で再認証の印を残しても、ID 連携を選ぶと上流へ伝えず（OIDC の `prompt`・SAML2 の `ForceAuthn`）、上流のセッションのまま入れ、戻った時刻を `auth_time` にしていた**（#563。`RT-563.*`）。**`auth_time` は上流の認証時刻（`auth_time`・`AuthnInstant`）にし、再認証を求めたのに上流が認証し直していなければ断る**（`IdFederationAuthTime`）。**上流の値が仕様どおりとは限らない** — **Keycloak の SAML2 の `AuthnInstant` は応答を作った時刻**で、E2E の上流で測れない分は単体テストで測る
- [ ] **利用者の項目の入力の確かめを、その項目を受けるすべての口（サインアップ・利用者の管理画面・管理者の作成と編集・外部ログインと ID 連携）に掛けているか。** **利用者名に `@` を禁じた（#151）が、利用者の管理画面の利用者名の変更（`/Manage/ChangeUserName`）だけ確かめておらず、`@` を含む利用者名に変えられ、その名前ではサインインできなくなった**（サインインは `@` を含めばメアドで引く。#629。`RT-629.1`）。**確かめを足したら、同じ項目を書き換える口を grep する**（`UserName =`・`Email =`）。項目ごとの口の表は #629 の本文。**利用者を作る口を足したら、同じ確かめを掛け、付けるロールを絞る** — **一括取り込み（`/UsersAdmin/Import`。#640）は、1 人ずつの作成と同じ利用者名・メアドの確かめを、行ごとに `UserImport` で掛け、管理のロール（`SystemAdmin`・`Admin`）を付けない**（一覧の書き違い 1 つで管理者を増やさない。`RT-640.1`）。**既に在る利用者を一覧で書き換えない**（取り込み直しで結果が変わらない）
- [ ] **利用者を作るのを止める設定が、利用者を作るすべての口に効いているか**（画面だけでなく、外部ログイン・ID 連携・API）。**`EnableSignupProcess=false` はサインアップの画面だけを閉じ、外部ログインは初めての利用者を作っていた**（`Role_Admin` も付く。Keycloak の GHSA-83x4-9cwr-5487 の型を当てて見つけた。#628。単体テスト `ExternalSignInSignupTests`）。**利用者を作る口を足したら、`AccountLink.MayCreateUserOnExternalSignIn` を通すか、閉じない理由を設定の説明に書く**（ID 連携はこの設定では閉じず、上流の登録の `create_users` で上流ごとに閉じる。`AccountLink.MayCreateUserOnIdFederation`。#633）。**E2E には外部ログインの相手が無い**ので、判定は単体で測る
- [ ] **利用者ごとにサインインの経路を限る設定が、サインインのすべての経路に効いているか**（パスワード・パスキー・ROPC・外部ログイン・ID 連携のほかの上流）。**#633 で、上流からだけ作る利用者（事前に登録した利用者）を持てるようにしたが、その利用者が下流でパスワードを決めれば、上流を通らずに入れ、上流の側の 2FA・無効化が効かなかった**（#639。`RT-639.*`）。**上流の登録の `email_domains` のドメインの利用者は、`AccountLink.MaySignInWithoutIdFederation`（ID 連携を伴わない経路）と `MaySignInByIdFederation`（ID 連携の戻り。上流が返したメアドと、結び付いた利用者の行のメアドの両方）で断る。** **サインインの経路を足したら、どちらかを通す。** **制限を決める値（メアド）を、本人が変えられないか**も見る — **利用者の管理画面でパスワードを決めてからメアドをドメインの外へ変えれば、本人が制限から外れられた**（別モデルのレビューで見つかった。`AccountLink.MayChangeEmail`。`RT-639.6`）。 **パスワードの経路で理由を出すのは、パスワードが合ったときだけ**（合わなければ今と同じ応答。#294）。**止めた上流の行のドメインも数える**（上流を止めても、ほかの経路で入れるようにならない）
- [ ] **ID 連携・外部ログインのサインインが、ほかのサインインの経路と同じ強さか**（OWASP ASVS 5.0.0 6.3.4）。**net10.0 は `bypassTwoFactor: true` で 2FA を通さず、上流が確かめたメアドで 2FA を有効にした既存の利用者にも自動で結び付けていた**ので、**上流のサインインだけで 2FA の利用者に入れた。net48 は結び付けのサインインで 2FA の印（`rememberBrowser: true`）を出していた**（#562。`RT-562.*`）。**2FA を求められたら 2FA の画面へ送り（失敗の扱いにしない）、2FA の利用者には自動で結び付けない。** **サインインの経路を足したら、2FA と印の扱いを、パスワードのサインインとそろえる**
- [ ] **メアドで既存の利用者に結び付けるとき、結び付ける先の利用者のメアドが確認済みかを見ているか。** **上流が確かめたメアド（`email_verified`）だけを見て、サインアップで作られた未確認の利用者にも結び付けていた**（#642。`RT-642.1`・単体テスト `AccountLinkConfirmedEmailTests`）。**サインアップは確認の前にパスワードを決めさせる**ので、未確認の利用者はメアドの持ち主が作ったとは限らない。**判定は `AccountLink.CheckLinkToExistingUser` の 1 か所**（設定 `RequireVerifiedEmailForAccountLinking` によらない）。**サインインの経路ごとに、未確認の利用者の扱いがそろっているか**も見る — **画面のサインインは未確認の利用者を入れないのに、ROPC はトークンを出していた**（`RT-642.2`）
- [ ] **総当たりへの備えが、利用者ごとのロックアウトだけになっていないか。2FA を求める設定が、サインインのすべての経路でそろっているか**（OWASP ASVS 5.0.0 6.3.1・6.3.3・6.3.4）。**サインインの画面には送信元ごとの上限が無く、多くの利用者に少しずつ試せ、ロックアウトは失敗の数えだけで掛かるので、利用者名を知る者がほかの利用者を締め出せた。2FA を求める設定も無く、ROPC は 2FA を有効にした利用者にもパスワードだけでトークンを出していた**（#569。`RT-569.1`〜`.5`。送信元ごとの上限 `RateLimitSignInPerIpPermits`、パスキーはロックアウトの間も通す、`RequireTwoFactorFor`）。**数えるパスを完全一致で決めていないか** — **既定のルート `{controller}/{action}/{id?}` で、`/Account/Login/x` も同じアクションに届き、上限を外せた**（別モデルのレビューで見つかった。`RT-569.1`・単体テスト `SignInRateLimitPathTests`）。**2FA を行えない経路（ROPC）は、2FA の利用者を断る。** **全画面に掛けるフィルタを足したら、API のコントローラ（`ControllerBase`）に掛けていないか** — **net10.0 のフィルタが、Cookie 付きで呼ばれた Discovery まで 2FA の設定へ送っていた**（`RT-569.4` で見つけた）。**許す画面は操作ごとに挙げる**（認可エンドポイント `/authorize` は `AccountController` に在る）。**セッションの印を、SecurityStamp の確かめで作り直されるクレームに置かない**（net10.0 の確かめは principal を作り直し、`amr` が消える。チケットのプロパティに置く）。**OTP（Email・SMS・認証アプリのコード）の再利用は、部品の既定では断らない**（`RT-569.6`・`.7` の観測。#585）
- [ ] **OTP（Email・SMS・プッシュ・認証アプリのコード）を、確かめに通った後に使い切りとして記録しているか。記録の鍵を、部品が比べる形にそろえているか**（OWASP ASVS 5.0.0 6.5.1・6.5.5）。**#569 までは部品（ASP.NET Identity）の既定のままで、使ったコードを寿命の間は何度でも受け、認証アプリのコードは前後 2 刻み（最長でおよそ 150 秒）を受けていた**（#585。`RT-569.6`・`.7`・`RT-585.1`）。**記録は利用者の管理の部品の `VerifyTwoFactorTokenAsync` の 1 か所**（`TwoFactorCodeLedger`）。**部品はコードを数として比べる**（先頭の 0・符号・空白・`-` を受ける）ので、**文字のまま記録すると、使ったコードが別のコードとして通る**（数に直す）。**同じコードを 2 回確かめる流れ（プッシュの承認の口 `/2fa_result` と、待っているブラウザのサインイン）では、先の確かめを記録しない**（`TwoFactorCodeLedger.VerifyOnly`）。**使い切りの記録を足すなら、汎用の表 `UsedOnce` に名前の空間を分けて置く**（ほかの用途の表に相乗りしない。既存の記録は #587 で移した）
- [ ] **サインインの経路ごとに、居ない利用者と居る利用者で、応答の形がそろっているか**（MPAS の方針。OWASP ASVS 5.0.0 6.3.8）。**パスワードのサインインは同じ文言にしていた（#294）が、WebAuthn のサインインの手順 1 は、居ない利用者名に「… is not found.」を返し、居る利用者名には options を返していた**（#570。`RT-570.*`）。**居ない利用者にも、資格情報を持たない利用者と同じ形（空の allowCredentials と challenge）を返し、例外の文言（利用者名を含む）を返さない。** **サインインの経路を足したら、居ない利用者名の応答を、居る利用者の応答と比べて測る**
- [ ] **帯域外の承認（プッシュの 2FA）を、それを出したサインインの試みに結び付けているか**（OWASP ASVS 5.0.0 6.6.2）。**承認を利用者の Id で保管しており、同じ利用者の 2FA の途中にある、どのブラウザでも受け取れた**ので、パスワードを知る者が正規の利用者と同時に試みると、利用者が承認した通知で、先に問い合わせたほうがサインインした（#560。`RT-560.1`）。**2FA のコードでは試みを見分けられない**（時刻で決まる形なので、同じ窓の中の試みに同じコードが出る）。**通知ごとに試みの値を作り、通知とブラウザの両方に渡し、両方が合うときだけ受け取る**（`TwoFactorPushProvider`）。**帯域外の手段を足したら、同じ利用者の 2 つのブラウザで測る**
- [ ] **ID 連携（RP の役）の戻りで、上流が返すと分かっている応答のパラメタが無いときに、照合を飛ばしていないか**（RFC 9207 §2.4）。**認可応答の `iss` は、在れば照合し、無ければ通していた**ので、`iss` を返すと広告している上流でも、`iss` を消した応答でサインインできた（#549。`RT-549.1`）。**分かる手段は、上流の登録の設定 → 上流の Discovery の `authorization_response_iss_parameter_supported`**（`IdFederationIssRequirement`）。**どちらでも分からない上流（RFC 9207 を実装していない OP）だけ、従来どおり受ける**
- [ ] **ID 連携（RP・SP の役）の戻りで、開始で控えた値が無いときに、照合を飛ばしていないか。** **部品は「期待値が空なら照合しない」**（Open棟梁 の `VerifyResponseWithReason`）— **控えた値が無いと、OIDC は要求の `state` も無ければ照合が通り、SAML2 は `RelayState`・`InResponseTo` を照合しなかった。連携を始めていないブラウザでも、上流の応答でサインインした**（ログイン CSRF。RFC 6749 §10.12・SAML Profiles §4.1.4.3。#449。`RT-449.2`・`.3`）。**控えた値が無ければ断る。**
  **途中の状態を、セッション（`SameSite=Strict`・`Lax`）に置いていないか** — **上流からの戻りは、別のサイトからの POST** なので、**上流が別のサイトにあると読めなかった**（#449。`RT-449.1`）。**E2E の上流は同じサイト（`localhost`）で、HttpClient は `SameSite` を見ないので、通しでは気付けない。** ブラウザのテストで、戻りを別のサイトのページから送って測る
- [ ] **別のサイトから届く POST の口（RP・SP からの要求）で、認証 Cookie が付くことに頼っていないか。** **認証 Cookie は `SameSite=Lax`**（net10.0。net48 は属性が無く、Chrome は作られてから 2 分だけ付ける）**なので、別のサイトからの POST には付かない** — **POST の `/end_session`（RP-Initiated Logout 1.0 §2 の MUST）は、サインインしていないと見て、ログアウトせずに RP へ戻していた**（#455。`RT-455.1`）。**同じサイトから送り直させる**（`EndSessionResubmit`）。**HttpClient の E2E は `SameSite` を見ない**ので、別のサイトのページから送るブラウザのテストで測る（Open棟梁 で、HttpClient の E2E が見落とした件の横展開）。**SAML2 の HTTP-POST Binding の要求も同じ形** — **サインイン済みでも未サインインと見て、サインインの画面へ直に送り、net10.0 版は毎回パスワードを求めた**（#456。`RT-456.1`）。**預けた後は、トップレベルの GET（続きの口）へ送る**（GET には `Lax` の Cookie が付く）。**サインインの画面を「サインイン済みなら先へ進める」にはしない**（再認証が壊れる）
- [ ] **読めない入力で 500 にしないか。** NUL 文字を含むフォームは、**net10.0 だけが例外で断る**（#331）。
  **フォームの値が無い・空のとき、null のまま使っていないか** — **サインインの画面は、`Email` が無い・空の送信で、null のまま利用者を引いて 500 になっていた**（既定の束ね方は空の欄を null にするので、ふつうの画面で利用者名を入れずに送っても起きた。#525。`RT-525.1`）。**1 つの POST を複数のボタン（通常のサインイン・ID 連携・FIDO2）が使う画面では、`[Required]` で一律に断れない**ので、使う分岐で確かめる
  **500 にしないために、例外を返し方の分かれ目に使っていないか** — **SAML2 の IdP の役は、読めない要求のまま応答を作り、`NullReferenceException` を `catch` で受けてエラー画面にしていた**ので、操作ログの「エラー応答を作れなかった」と、本当に作れなかった場合を見分けられなかった（#636。`RT-636.1`）。**#635 で足したテストのログで見つけた**（画面は正しく、テストは通っていた）。**振る舞い（画面）が同じ直しは、画面だけを測るテストでは直す前の版でも通る**ので、ログの行（要求ごとに引ける鍵を付ける。#631・#636）で測る
- [ ] **預けた JSON（Request Object など）の値を、型を確かめずに `(string)` で読んでいないか。** **配列・オブジェクトは、預けた後の別の口（`/authorize`）で例外になる** — **PAR・`/ros` は `dpop_jkt`・`nonce`・`state` などの型を見ずに預かり、PAR そのものか `/authorize` が 500 になっていた**（#377。`RT-377.1`）。**預かる口で断り、読む側は例外にしない。** **1 つ見つけたら、同じ JSON から読むほかの値も見る**（本文は `dpop_jkt` だけを挙げていた）。**型を `JTokenType.String` だけで見ない** — 既定の読み方は、日付の形の文字列を `Date` にする（OpenTouryo#662。#377 の別モデルのレビュー。`RT-377.1`）。**預けて読み直す JSON は、日付に変えない読み方（`JwtUtil.TryParseObjectAsIs`）で読む** — **預けた `state` が `/authorize` の応答で書き換わっていた**（#403。`RT-403.1`）。**時差付きの値で測るなら、手元の機械と違う時差にする**（同じ時差では書き換わらない）。**JWT のクレームも同じ** — **`aud` の照合（`IdTokenAudience.Matches`）は、文字列か配列かだけを見て `(string)` で変えていたので、署名の合う `software_statement` の `aud` がオブジェクトだと、動的登録の口が 500 になっていた**（#526。`RT-526.1`、単体テスト `IdTokenAudienceTests`）。**同じ部品を使うほかの口（ID 連携の上流の ID トークン）も見る**。**クライアント認証の入口も同じ** — **`client_assertion` の `iss` を `(string)` で読み、オブジェクト・配列の `iss` で `/token`・`/par`・`/revoke` が 500 になっていた**（#551。`RT-551.1`。`RT-488.12` は数の `iss` しか測っていなかった。**型の違いは、数だけでなくオブジェクト・配列でも測る**）。**JWT の payload は UTF-8 で読む**（RFC 7519 §7.2）— **PAR だけが us-ascii で読み、日本語の `state` が「?」に変わっていた**（#404。`RT-404.1`）。**ASCII でない値で測るなら、テストの部品が `\u` でエスケープしていないかを見る**（既定の部品はエスケープするので、直す前でも通っていた）

### DB（`Data`）

- [ ] パラメタ化できる値を、パラメタにしているか
- [ ] **認証に使える秘密（パスワード・回復コード）を、平文で保管していないか**（ASVS 5.0.0 6.5.2・11.4.2。112 ビットに満たないものは、ソルト付きの承認されたハッシュ）。**2FA の回復コードは、平文を ; でつないで `TotpTokens` に保管していた**ので、DB を読める者は 2FA を越えられた（#564。単体テスト `RecoveryCodeHashTests`）。**計算量の大きい KDF（PBKDF2。Open棟梁 の `GetPasswordHashV3`。OpenTouryo#830）でハッシュにする**（`SecretHasher`）。**鍵付きの HMAC で鍵の導出だけをストレッチする方式（パスワードの `$2$`）は、総当たりに耐えない**（#564 の作りかけを別モデルのレビューで直した。**パスワードの `$2$` も同じで、#575 で PBKDF2 にした**。`RT-575.*`・単体テスト `PasswordHashTests`）。**方式を変えたら、前の形を照合して置き換える経路のすべて（画面・パスワードの確認・ROPC）を見る** — **ROPC は照合の結果を `HasFlag(Success)` で見ており、置き換えを求める `SuccessRehashNeeded` を失敗と見るところだった**。**置き換えで SecurityStamp を変えない**（net10.0 の Identity の基底は変え、#559 の確かめでほかのセッションを切る）。**複数の値と照らすなら、照合の時間が件数で増えないか**を見る（組に共通のソルトなら導出は 1 回）。**ハッシュにすると長くなる** — **列の幅（`TotpTokens.Value` は 128 文字だった）に入るかを、3 方言で見る**。**Identity の既定の保管（`IUserTwoFactorRecoveryCodeStore`）に任せると平文になる**（自前の保管を足したら、何を平文で書いているかを見る）
- [ ] **戻す必要のある秘密（クライアントの秘密・上流の秘密）を、改ざんを確かめる暗号で保管しているか**（ASVS 5.0.0 11.3.2・11.3.3。付録 C は CBC に MAC を求める）。**パスワードから鍵を導くなら、回数が付録 C の下限（PBKDF2-SHA256 の 60 万回）に届くか**（11.4.4）。**利用者ストアの秘密（`SecretProtector`）は、MAC の無い AES-CBC・10 万回で、pairwise の `sub`（`PPIDExtension`）も MAC の無い AES-CBC で作り、表に無い `sub` を確かめずに復号して利用者を引いていた**（#646。`SecretProtectorTests`・`PairwiseSubjectTests`・`RT-646.1`）。**暗号は Open棟梁 の `AeadA256Gcm`（net48 版でも動く）で書き、形を接頭辞（`enc:v2:`）で持ち、古い形は読むだけにして次の保存で書き直す。** **回数を上げたら、1 要求で何件導くかを見る** — **net48 版の PBKDF2 は 60 万回で 1 回 4 秒かかり、1 件ごとに導くと、種データの 63 件を保存する要求が 60 秒を超えた**（多く読む列は、プロセスで 1 回導いて HKDF で分ける。`SecretKeyDerivation`）。**識別子（pairwise の `sub`・persistent の NameID）は、戻せる暗号で作らず、表に記録して表で引く**（記録できなければ出さない）。**表の Sector に接頭辞で名前の空間を足したら、その形の `client_id` を作らせない**（`host:`・`saml:`）
- [ ] **3 方言（SQL Server・Oracle・PostgreSQL）と `mem` で、同じ意味になるか**。**大文字小文字の扱いを、照合順序に任せていないか** — **net48 版だけ、利用者名・メアドを元の列とそのままの値で比べており、Oracle では区別し、引けない利用者を作りに行って一意制約で落ちた**（SQL Server は既定の照合順序で区別しないので、`mem`・SQL Server の通しでは見つからない。#645。`RT-645.*`・単体テスト `NormalizeKeyTests`）。**正規化した列で、書く側と同じ形（`ApplicationUser.NormalizeKey`）の値と比べる**。**`#if NETFX` の分岐は、net10.0 版の通しでは踏まない**（両版で同じ SQL かを見る）
- [ ] **設定で切り替わるモード（STS 専用モード。`OnlySts`）で、利用者を引く口ごとの分岐がそろっているか。** **STS 専用モードの「テスト用のコード」（管理者を返す）は `FindById`・`FindByName` にだけ在り、`FindByEmail` は例外を投げ、`FindByName` は利用者名と比べなかった**ので、#151 でサインインの画面がメアドで引くようにしてから、**誰もサインインできなかった**（#594。`RT-594.1`）。**画面が引き方を変えたら、モードの分岐も見る。** **通しの既定の構成（3 つの設定が true）では気付けない**（`container/E2E` の `stsonly` で測る）。**モードで書き込みを止めて、状態を捨てていないか**も見る — **STS 専用モードは `Update` を何もしない分岐にし、利用者を引くたびに新しい Id で作り直していたので、`sub` が毎回変わり、ロックアウトが効かず、サインアウトでセッションが終わらなかった**（#595。`RT-595.*`）。**止めるのは外のストアが持つもの（利用者の属性・パスワード）だけにし、MPAS の状態は影の行に書く**。**外のストアの実装（`IExternalUserDirectory`）へ渡す値を、MPAS の入口で絞っているか** — **入口は null のパスワードだけを断り、ROPC は空のパスワードを実装へ渡していたので、空を断らずに bind する LDAP の実装では、認証なしの bind を許すサーバ（RFC 4513 §5.1.2）に対して、空のパスワードにトークンが出えた**（#641。`ExternalUserDirectoryTests`。同梱の既定の実装と LDAP のサンプルは空を断るので当たらなかった。**実装の側だけに任せない**）。**LDAP の実装は、フィルタの値をエスケープし（RFC 4515 §3）、1 人に決まらなければ居ないとする**（同じメアドの 2 人のどちらかに入れない。`RT-641.6`。サンプル `Samples/LdapUserDirectory`）
- [ ] **`mem` に無い制約（外部キーなど）に当たらないか。`mem` だけの通しでは見つからない**（#327）
- [ ] **`mem` は、利用者の物をすべての要求で共有する。** ストアの一覧（`MemoryStoreList`）の外で、ロックなしに書き換える一覧を足していないか（#325・#331）
- [ ] **外部キーの子の列に、その列が先頭のインデックスがあるか。無いと親の削除が全件走査になり、デッドロックする**（#329。`UserStoreDdlTests`）
- [ ] DDL を変えたなら、配備済みの DB への手順を書いたか
- [ ] **読んだ値で書き戻していないか。** 並行した要求の更新が消える、使い捨ての値を 2 回使える（#316）
- [ ] **読み取りの失敗を「無い」として返していないか。** パスワードの誤りと見分けが付かず、ロールを読めないままサインインできる（#331）。
  **投げ直すなら、DB が受け付けない入力（NUL 文字、列の幅を大きく超える値）で 500 にならないか。**
  **利用者に限らず、外から来た値（コード・トークン・`client_id`、画面のフォーム、管理画面の `key` など）で引く口すべて**である。
  **net48 版は、例外をエラー画面への 302 にする**ので、状態コードだけでは見つからない（ACCESS ログの `OnException` を見る）。
  Oracle は 4000 文字を超える文字列のパラメタを例外にする（`mem` には幅が無いので、`mem` の通しでは見つからない）。
  **書く側も同じ** — **預ける要求（`RequestObject.Value`）の列が、SQL Server は `nvarchar(max)`、Oracle・PostgreSQL は 2000 文字で、長い要求を PAR に預けると Oracle・PostgreSQL だけ 500 になっていた**（#513。`RT-513.*`）。**3 方言で列の幅がそろっているか**（`CompareDdl.ps1` は列の名前しか見ない）、**外から来る値の大きさの上限を、列の幅ではなく設定で決めているか**を見る。**Oracle の NCLOB に 4000 文字を超える値を入れるなら、パラメタの型を指定する**（`Data.OracleNClob`）。**1 つの列を直したら、同じ幅の列（外から来た値が入るもの）も見る** — **認可コードの保管（`AuthenticationCodeDictionary.Value`）も同じ 2000 文字で、長い `nonce` の要求に認可コードを出すところで 500 になっていた**（#514。`RT-514.1`）。**画面の入力も、列の幅で断っているか** — **メアドの画面は `[EmailAddress]` だけで長さを見ておらず、256 文字を超えるメアドは、メアドの変更では確認のリンクを踏んだところで 500 になっていた**（#515。`RT-515.*`。`mem` は列の幅が無いので通る）。**外から来た値を、使う分に絞らずに記録していないか** — **同意の記録に、発行しない（知らない）scope まで書き、前に同意した分と合わせて列の幅（1024 文字）を超え、DB のストアで同意したところで 500 になっていた**（#524。`RT-524.1`）。**発行する scope に絞れば列に収まるので、列は広げなかった**（判定も同じ絞り込みにそろえる）。**同じ値を保管するほかの口も見る** — **デバイス認可の口（`/device_authz`）も、要求の scope をそのまま `client_id` と組で保管の列（256 文字）に入れ、長い scope で 500 になっていた**（#521。`RT-521.1`。発行する scope だけを保管し、それでも超えるなら `invalid_request`）。**方言で幅が違う列は、最も狭い幅に合わせて口で断る** — **認証デバイスの宛先（`Users.DeviceToken`）は、SQL Server だけ `nvarchar(max)` で、Oracle・PostgreSQL の 2000 文字を超える値は、その 2 つのストアだけ 500 になっていた**（#522。`RT-522.1`。`Const.MaxLengthOfDeviceToken`）。**引く口の幅の確かめ（`IsSearchable`）が、同じ表を引くすべての口に入っているか**も見る — **`/ciba_result` だけ入っていなかった**（`ReceiveTokenReq` は #331 で入れた）
  **ただし「無い」が「通す」になる口（使用済みの記録・失敗の数え）では、引かずに「無い」としない**（#331）
- [ ] **更新の結果を見ているか。競合で負けたとき、失敗のまま返していないか**（#331）。
  同じ利用者の行は、無関係な更新（サインインの数え、別の端末）でも書き換わる。**読み直して、変えた項目だけを当て直す**（`UpdateWithRetryAsync`）。
  **失敗を null で返す API**（`GenerateNewTwoFactorRecoveryCodesAsync`）**も、結果である**（#331）。
  **子の行を書いてから利用者の行を更新する API**（`AddLoginAsync`・`AddClaimAsync`・`RemoveLoginAsync`）は、**行は書けているのに競合で失敗を返す**（ID 連携がエラー画面で終わった。#331 の `RT-294.23`）

### 全般（汎用認証サイトの補足）

- [ ] **net48 と net10.0 で、同じ振る舞いになるか**（片方だけ直していないか）
- [ ] **外の値（利用者名・メアド・相手から来た値）をログに書くとき、その値で行を分けられないか**（OWASP ASVS 5.0.0 16.4.1。CWE-117）。**操作ログの行の多くは利用者名を `string.Format` でそのまま書き、利用者名は制御文字を断らなかった**ので、改行を含む利用者名でサインアップすると、偽の行を足せた（#657。`RT-657.*`）。**操作ログは書き出しの口（`Logging.MyOperationTrace`）で行の全体を符号化する**（`Logging.ToOperationLine`。値ごとに掛けると、足し忘れた行で再び分かれる）。**複数行の値（例外の `ToString()`）を操作ログに書かない**（`Logging.ExceptionSummary` で 1 行に縮める）。**ほかのロガーに書く口を足したら、同じく符号化しているかを見る**（ACCESS の列は Open棟梁 の `LogSanitizer.EncodeField`）。**利用者の項目の確かめに制御文字を含めているか**も見る（利用者名は `UserIdentifier.IsValidUserName`）
- [ ] **認証と認可の失敗を、成功と同じく操作ログに残しているか**（OWASP ASVS 5.0.0 16.3.1・16.3.2）。**以前は、サインイン・2FA の成功だけを書き、失敗・ロックアウト・管理画面の認可の失敗は、画面を返すだけだった**（#654。`RT-654.*`）。**行は `Logging.MyAuthenticationFailureTrace`・`MyAuthorizationFailureTrace` の 1 か所で作る。** **サインインの経路・2FA の手段・管理画面を足したら、失敗の分岐で書く**（ロールで閉じるなら、net48 版は `LoggedAuthorize`）。**ロックアウトの理由は、部品の戻り値ではなく、試みの前と後の状態で決める**（net48 版の ASP.NET Identity 2 は、ロックアウトを掛けた試みに失敗を返す）。**ログに書いても、画面の応答は変えない**（#294・#570）
- [ ] **OS（Windows・Linux）で、同じ振る舞いになるか。** **絶対 URI かを `Uri.TryCreate(…, UriKind.Absolute, …)` だけで決めていないか** —
  **Unix では `/` で始まる値を `file` の絶対 URI にする**ので、**Linux では動的登録の `redirect_uris` に相対パスが通っていた**（`//host`・`C:/x` は Windows でも `file` として通っていた）。
  **`IsWellFormedUriString` を併せて見るか、スキームを絞る**（#437。`RT-307.4`・`RT-437.1`）。**Linux の E2E（CI の `e2e-linux`）で見つかった**。
  **ただし `IsWellFormedUriString` は、符号化していない非 ASCII を、.NET Framework では断り .NET では受ける**（net48 と net10.0 で分かれる。別モデルのレビューで見つかった）。**揃えるなら、文字で先に断る**
- [ ] **実行の時に型の名前で読む差し込み口（レイトバインド）を、アプリの `deps.json` に載らない DLL で確かめたか。** **net10.0 の既定の読み込みは、bin に置いただけの DLL を `Type.GetType` で引かない** — **STS 専用モードの外のストアの実装（`ExternalUserDirectoryType`）は、文書のとおり bin に置くと、差し替えた net10.0 版が起動で止まっていた**（#595 の単体テストは、テストのアセンブリの中の型でしか確かめていなかった。#643。単体テスト `ExternalUserDirectoryBinTests`）。**パスで読むなら、名前で bin の外を読ませない**（`../x`・`/tmp/x` は、.NET のアセンブリ名として通る）。**依存の DLL も引けるか**を見る
- [ ] **要求のたびに、設定・鍵のファイルを読んでいないか。** 運用で置き換えるファイルは、置き換えの瞬間に重なった要求が読めずに 500 になる — **アクセス トークンの検証が、要求のたびに `JwkSet.json` を読んでいた**（#407。単体テスト `SigningJwkSetTests`）。**控えて、読めなければ前の中身で続ける**
- [ ] **変更が当たる脅威の一覧の行（`ANALYSIS-IdP.threat.md`）と要求の一覧の行の、判定と測るテストを直したか**（不適合を直したら「測る」に。新しい口・パラメタを足したら、当たる行が無いかを探す。#486）
- [ ] テストが変更した分岐を通っているかは、[`COVERAGE.md`](root/programs/Tests/COVERAGE.md) の手順で測り、HTML で行を見る
- [ ] 見つかった型の横展開は、別のエンドポイントに残っていないかで見る
- [ ] **テストが、時間の窓（ロックアウト・`max_age`・レート制限の窓・ポーリングの間隔）の中で終わる前提に立っていないか。**
  通しの負荷で応答が遅くなると落ちる（#325・#331）。**窓に対して、何往復を何秒で済ませる前提か**を見る。
  **打ち切りは回数ではなく時間で決める**（`RT-305.5`）。
  **窓を過ぎてから確かめた結果は、合否に使わず数え直す**（ロックアウト。`LockoutWindow`。ポーリングの `slow_down` も同じ — **2 回目が `interval` を過ぎてから届き、通しで落ちていた**。#574。`RT-305.1`・`.2`）
- [ ] **ブラウザのテスト（`Tests/WebUI`）で、操作の後に、待たない API（`CountAsync` など）で画面を読んでいないか。**
  **読み込みの状態の通知（`WaitForLoadStateAsync`・`WaitForURLAsync`）ではなく、測る要素が現れるのを待つ**（#325・#331。`UI-1.1`）
- [ ] **画面のボタンの送信を、jQuery の ready（`$(function)`）の中で付けるハンドラだけに任せていないか**（`type="button"` のボタン）。
  **jQuery 3 は ready のハンドラをタイマーで後から呼ぶ**ので、それまでに押すと何も起きない — **サインインのボタンがそうで、適合性テストの自動操作のブラウザが CI で 1 回目に 1〜2 割落ちていた**（#440。`RT-440.1`）。
  **ハンドラは、スクリプトが動いた時点で付ける**（`$(document).on("click", "#id", …)` の委譲）。**ブラウザの E2E は、入力している間に ready が済むので気付けない**（`RT-440.1` は ready を遅らせて測る）
  **ブラウザのテストが、リダイレクトで移った画面のボタンを、スクリプトが動く前に押していないか** — **`GotoAsync` で開いた画面は `DOMContentLoaded` まで待つが、リダイレクトで移った画面は URL が変わった時点で次へ進む**ので、`#Email` が現れてもハンドラがまだ無く、**ID 連携の上流のサインインのボタンを押しても送信が出なかった**（通しの負荷で、移って 0.6 秒で押した。#509。`RT-449.1`・`RT-457.1`・`RT-470.*`）。**`WebUi.ClickToSendAsync` で、`readyState` を待ってから押し、送信が出なければ 1 回だけ押し直す**。**別の要求の完了を印にするなら、控える値を読み終えてから印を立てる**（戻りの印を `Origin` を読む前に立て、「Origin: 空」で落ちた。#509）

### レビュー役（汎用認証サイトの補足）

- **指摘の再現の方法**は、`RT-<Issue>` にできるかで書く
- **終了の条件**（`QUALITY.common.md` 4 節）を回数で決めないのは、#294 で、2 回目のほうが項目の多いファイルがあったため
- レビュー役を回すのは、[`AGENTS.md`](AGENTS.md)「完了の前に、別モデルのレビューを回す」。回し方は `QUALITY.common.md` 4 節「サブエージェントで回す」
- 見つけた問題がセキュリティの弱点なら、[`AGENTS.md`](AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」による

---

## 5. フィードバックの輪

- `QUALITY.common.md` 5 節のとおり。回帰テストの名前は「このリポジトリの値」（`RT-<Issue>`）
- `Found-By:` を導入の前のコミットへ遡って数えるなら、Wiki の集計で行う（コミットは書き換えない）

---

## 6. 計測

リリースごとに見る（Wiki の「開発基盤の KPI と KGI」の「AI 駆動開発の品質の指標」）。共通の指標は `QUALITY.common.md` 6 節。汎用認証サイトでは、次も見る。

- 品質マップの単位で、根拠の種類（**外部の仕様 / Issue / リポジトリの前提**）の割合（7 節。数え方は下の「根拠の種類」）
- 品質マップの単位で、E2E のカバレッジ（[`COVERAGE.md`](root/programs/Tests/COVERAGE.md)。**判定には使わない**）
- **適合性テストの、プランごとの PASSED・FAILED の数**（リリースの前に回したもの。2 節）と、**起票した不適合の数・直した数**。
  **FAILED には、自動では回せないモジュールと、1 つの不適合で止まったモジュールも含まれる**ので、数だけで比べず、仕分けた結果と並べて見る

### 根拠の種類（初回の基準。[`CountBasis.ps1`](root/CountBasis.ps1)。2026/11/01）

**E2E はサイトを外から叩くので、テストと名前空間は 1 対 1 に対応しない。** そのため、品質マップの名前空間ではなく、テストの群で数える。
外部の仕様と Issue の両方を挙げる根拠は、外部の仕様に数える。**根拠の内容が正しいかは、この数では分からない。**

| 群 | テスト | 外部の仕様 | うち節あり | Issue | リポジトリの前提 |
|---|---:|---:|---:|---:|---:|
| SM | 6 | 4（67%） | 4（100%） | 1（17%） | 1（17%） |
| TC | 20 | 20（100%） | 20（100%） | 0（0%） | 0（0%） |
| EX | 42 | 42（100%） | 42（100%） | 0（0%） | 0（0%） |
| RT | 361 | 278（77%） | 260（94%） | 83（23%） | 0（0%） |
| FA | 14 | 12（86%） | 9（75%） | 2（14%） | 0（0%） |
| 21 | 2 | 2（100%） | 2（100%） | 0（0%） | 0（0%） |
| SA | 22 | 20（91%） | 18（90%） | 2（9%） | 0（0%） |
| CN | 17 | 6（35%） | 4（67%） | 11（65%） | 0（0%） |
| UI | 1 | 0（0%） | 0 | 1（100%） | 0（0%） |
| 計 | 485 | 384（79%） | 359（93%） | 100（21%） | 1（0%） |

---

## 7. 期待値の根拠の書き方

**`TestReport` の `basis` に書く。** `basis` は必須の引数なので、有無ではなく**種類**を見る。
単体テスト（`Tests/UnitTests`）は `[Basis("...")]` に書く。**無いテストは `BasisRequiredTests` が落とす。**

```csharp
TestReport r = this.Report("EX-2.7",
    "何を確かめるテストか",
    "観点（何が満たされていれば良いのか）",
    "RFC 7009 §2.1 / #322");
```

- 根拠の種類（外部の仕様・Issue・リポジトリの前提）と書き方の例は `QUALITY.common.md` 7 節。外部の仕様は `RFC 7009 §2.1`、`OIDC Core 1.0 §3.1.2.1` のように**節まで書く**
- 導入のときの節番号の確認（2026/11/01）：節を挙げた 142 種のすべてと SAML の節について、原典に節があり、見出しがテストの題と合うかを見た。
  疑わしいものは本文まで読み、誤り 7 件を直した。**全件の本文を読んだわけではない**
- **`basis` を変えるのは期待値の変更**（3 節）

---

## 8. エージェント向けチェックリスト

共通の項目は `QUALITY.common.md` 8 節。汎用認証サイトでは、次も確かめる。

- [ ] テストを足したなら、判定できない値は `Observe` にしたか（2 節・7 節）
- [ ] テストの文面を変えたなら、`TESTCASES.md` を作り直したか（3 節）
- [ ] リスクが「高」の名前空間を `fixed` で変えたなら、`quality-reviewer` を回し、`Reviewed-with: quality-reviewer (<モデル ID>)` を書いたか（4 節）
- [ ] 適合性テストで見つかった不適合を直したなら、`fixed` の前に、そのプランを回したか（2 節）
