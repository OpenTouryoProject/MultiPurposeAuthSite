# ANALYSIS-IdP.implementation.md — 実装の「こうあるべき」と、レビューの範囲

対象: `root/programs` の IdP / STS 実装（`CommonLibrary` ＋ 両版のサイト） / 最終更新: 2026-11-30（#399 で作成）

**実装を、どういう形に保つべきか（基準）と、今どこまでレビューしたか（範囲）と、見つけた点**を書く。
**直すのは、リファクタリングの Issue（[#294](https://github.com/OpenTouryoProject/MultiPurposeAuthSite/issues/294)）で行う。** 本書は直さない。
入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)。コーディング規約そのもの（ヘッダ・改行・秘密）は [`../../11_CODING.md`](../../11_CODING.md)、名前空間ごとのリスクは [`../../../QUALITY.md`](../../../QUALITY.md) 1 節。

- **本書は公開ファイルである。** 未修正のセキュリティの弱点は書かない（[`../../../AGENTS.md`](../../../AGENTS.md)）
- 数字は 2026-11-30 のコードを数えたもの（`wc -l` と、型の宣言の前の `<summary>` の有無）

---

## 1. こうあるべき（基準）

### 1.1 ファイルの位置

**名前空間で、何の部品かが分かること。**`QUALITY.md` 1 節の品質マップの単位と同じ切り方にする。

| 名前空間（フォルダ） | 置くもの | 置かないもの |
|---|---|---|
| `TokenProviders` | OAuth2 / OIDC のエンドポイントの判定とトークンの組み立て（`CmnEndpoints.*`・`CmnAccessToken.*`・`CmnIdToken`） | 画面・HTTP の入出力 |
| `Extensions.Sts` | 拡張仕様ごとの部品（PAR・JAR・JARM・DPoP・CIBA・Device・DCR・Logout・Discovery）と、その状態の保存 | 仕様に依らない共通の道具 |
| `SamlProviders` | SAML2 の IdP の役と ID 連携（SP の役） | |
| `Util.Sts`・`Util.IdP` | クライアントの登録の引き方・画面に出す値の絞り・鍵の表など、STS / IdP の中で使い回す道具 | 仕様の判定そのもの |
| `Util.Test` | **テストと自己テストのためのもの**。製品の経路からは、`IsDebug` か `SeedsTestData` で閉じた 1 行のフックでだけ呼ぶ（`QUALITY.md` 1 節） | 製品の振る舞い |
| `Controllers`（両版） | HTTP の入出力・画面・リダイレクト。**判定は `CommonLibrary` に置き、両版から呼ぶ** | 両版で同じ判定の重複 |

### 1.2 ファイルの分け方とリージョン

- **大きなクラスは、責務ごとの partial に分ける**（`AccountController.*.cs`・`CmnEndpoints.*.cs` の形。#294）。**目安は 1 ファイル 1,000 行前後まで**（今の最大は 1,649 行。2 節）
- **partial のファイル名は `クラス名.責務.cs`。** 1 つの責務が 1 つのファイルに収まること（責務をまたいで読まずに済む）
- **300 行を超えるファイルには `#region` で見出しを付ける**（今、超えて付いていないファイルは無い）

### 1.3 コメント

- **型には `<summary>` で要約を付ける**（何の部品か）。**経緯は `<remarks>` かヘッダの更新履歴に書き、要約に混ぜない**
- **判定の分岐・検証を省く分岐には、根拠（仕様の節・Issue）をコメントで書く**（`QUALITY.common.md` 4 節「検証を省く分岐」）
- **経緯のコメントは厚くしすぎない**（#294 の「コメント最適化」：改修の部分が厚く、全体を俯瞰する要約が薄い）

### 1.4 net48 と net10.0 の対称

- **Controller は両版で同じファイルの組を持つ**（今の差は net10.0 だけの `ValuesController.cs`。疎通の確認用で、#219 で閉じられる）
- **差は、ランタイムの違いから来るものだけにする。** 差がある所には、理由をコメントに書く。知られている差：
  - **例外の扱い**：net48 は例外をエラー画面への 302 にする（状態コードだけでは 500 が見えない。`QUALITY.md` 4 節「DB」）
  - **入力の読み方**：NUL 文字を含むフォームは、net10.0 だけが例外で断る（#331）
  - **画面の文字**：net10.0 の Razor は非 ASCII を数値文字参照で出す（`14_TESTING.md` 10 節）
  - **URI の判定**：`IsWellFormedUriString` は非 ASCII を、.NET Framework では断り .NET では受ける（#437）
- **片方だけ直さない**（`QUALITY.md` 4 節「全般」）

### 1.5 リテラル・パラメタ

- **プロトコルの名前（パラメタ・クレーム・エラー コード）は、Open棟梁 の `OAuth2AndOIDCConst` か `Co/Const.cs` の定数を使う**（#337）
- **一覧（受ける alg・方法・グラント）は 1 か所から作り、広告・検証・画面が同じものを見る**（#262・#294。`JwsFactory.SupportedAlgs`・`CmnEndpoints.TokenEndpointAuthMethods` など）
- **名前の集合を、空白区切りの 1 つの文字列と部分一致（`IndexOf`）で表さない**（3 節の I-2）
- **既定値と、運用で変えたい値は設定に出す。** 設定のキーを足したら `13_CONFIGURATION.md` と雛形に書く

### 1.6 ログとテスト

- **検証の成否（署名・`aud`・期限・縛り）で断った理由は、OPERATION のログに残す**（#253・#294 の「テスト」）。外から来た値は `LogSanitizer` を通す
- **判定の分岐を足したら、その分岐を通るテストを足す**（`QUALITY.common.md` 4 節）。届いていない行は [`../Tests/COVERAGE.md`](../Tests/COVERAGE.md) の手順で見る

---

## 2. 今の形（計測）

| 観点 | 今 | 基準との差 |
|---|---|---|
| 1,000 行を超えるファイル（`CommonLibrary`。`.Designer.cs` を除く） | `CmnEndpoints.Token.cs` 1,649・`CmnEndpoints.ClientAuthentication.cs` 1,461・`ClientRegistrationProvider.Metadata.cs` 1,171・`Helper.ClientMetadata.cs` 1,145・`CmnEndpoints.Authorize.cs` 1,108・`Util/Test/TestClients.cs` 1,088・`Util/Test/SelfTestClient.cs` 1,013・`Data/UserStoreCore.cs` 1,004 | 目安を超える。**分けるなら `CmnEndpoints.Token.cs`（グラントごと）と `ClientAuthentication.cs`（方法ごと）から** |
| 1,000 行を超えるファイル（Controller） | `AccountController.Authorize.cs`（net10.0 1,641・net48 1,644）・`AccountController.IdFederation.cs`（1,241・1,238）・`AccountController.SelfTest.cs`（1,006・995） | 同上。history の E-8（`AccountController.cs` 4,402 行）は #294 で partial に分けた後の数 |
| 型の要約（`<summary>`） | 217 のうち 15 が無い | **ViewModel 6・Entity 4・FIDO 3・Password 2**（`ApplicationUser`・`ApplicationRole`・`StoredCredential`・`WebAuthnHelper`・`CustomPasswordHasher` ほか。**Entity と Password は `#if` で net48 と net10.0 の宣言が 2 つ並ぶので、1 つの型を 2 と数えている**） |
| 300 行を超えて `#region` が無いファイル | 無い | — |
| Controller のファイルの組 | net10.0 42・net48 41（差は `ValuesController.cs` だけ） | 揃っている |
| 同じ名前で、行数が 60 行より多く違う Controller | `AccountController.SignIn`（606 / 489）・`AccountController.TwoFactor`（621 / 402）・`AccountController.TestData`（277 / 198）・`ManageController`（373 / 265）・`ManageController.Data`（547 / 311）・`ManageController.Helper`（447 / 346）・`ManageController.TwoFactor`（667 / 369）・`ErrorController`（90 / 232）（net10.0 / net48） | **差の理由を、1 行ずつは読んで確かめていない**（#294 の「直近の 2 件」も、機械的な照合が中心だった）。ランタイムの差（Identity の API・WebAuthn は net10.0 だけ・net48 の例外の扱い）で説明できるかを見る |

---

## 3. 見つけた点（#399）

**#399 の分析（function・configuration・testcase）の途中で、コードを読んで見つけたもの。** 不適合（#445・#446）は function.md と Issue にあり、ここには実装の形の点だけを書く。

| # | どこ | 何が | 基準 | 扱い |
|---|---|---|---|---|
| **I-1** | `TokenProviders/CmnIdToken.cs`（`claims` の `id_token` の処理） | **処理が空のまま、利用者を DB から引いて捨てている**（`CmnUserStore.FindByName` の結果を使わない）。`claims` に `id_token` を含む要求のたびに、要らない問い合わせが走る | 1.3・1.5 | #294 へ。`claims` に対応するまでは、引くのをやめて、対応していないことをコメントに書く |
| **I-2** | 同（id_token に残すクレームの選び方） | **残す名前を `"iss sub aud client_id exp iat nonce auth_time sid".IndexOf(key)` の部分一致で決めている。** 今の名前では誤りは出ないが、この文字列の一部になる名前（`id`・`at` など）のクレームを足すと、黙って id_token に残る | 1.5 | #294 へ。名前の集合（`HashSet`）にする |
| **I-3** | `Util/Sts/Helper.ClientMetadata.cs`（構成ファイルの真偽値） | **`bool.TryParse` で読み、読めなければ false（強制しない）になる**（`require_*`・`*_bound_access_tokens`）。構成ファイルの値には、保存の前に確かめる段が無い | 1.5 | #294 へ。読めない値を起動のときに知らせる（`ProductionCheck` で見るか、ログに出す） |
| **I-4** | 管理画面の登録の欄（両版の `AddSaml2OAuth2Data.cshtml`） | **EC の公開鍵の欄が無い**（RSA はある）。`sector_identifier_uri`・`request_uris` は、行き先を確かめるために動的登録だけにした（#364・#374）と注記があるが、EC の鍵には理由が書かれていない | 1.3 | #294 へ。欄を足すか、無い理由をコメントに書く（どちらにするかは人が決める） |
| **I-5** | `13_CONFIGURATION.md` の動的登録の表 | **コードと食い違っていた**（`jwks_uri` を「断る」のまま。#309 から受けている） | — | **#399 で直した**（段 3）。**受けるメタデータの一覧が、コード（`ClientRegistrationProvider.Metadata.cs`）と文書の 2 か所にある**ので、またずれうる |
| **I-6** | 2 節の行数の差が大きい Controller | 差の理由を、1 行ずつは確かめていない | 1.4 | #294 へ（「非対称」の項目）。**`AccountController.TwoFactor`・`ManageController.TwoFactor` から**（2FA は `QUALITY.md` で人が見る箇所に近い） |

**history に残っている E 群**（#294 の「残り」）：E-1（Minimal Hosting）・E-15（1 要求に 1 つの認証の方法）・E-16（CIBA の送れなかった要求の後始末）・E-17（`user_code` の大文字小文字）。E-15・E-17 は function.md でも「残っている不適合」にしてある。

---

## 4. レビューの範囲

**#294 の進捗（2026-11-02 のコメント）に、モジュールごとにレビューした範囲が残っている。** それと突き合わせて、まだ見ていない所を挙げる。

| 単位（`QUALITY.md` 1 節） | #294 でレビューした | まだ見ていない（ファイル単位のレビューの記録が無い） |
|---|---|---|
| `TokenProviders`（高） | `CmnEndpoints.*`・`CmnAccessToken.*` | **`CmnIdToken`**（I-1・I-2）・**`AuthorizationCodeProvider`** |
| `Extensions.Sts`（高） | 動的登録（`ClientRegistrationProvider.*`） | **`CmnRequestObjectEndpoint`・`CmnDPoP`・`DPoPProofProvider`・`CibaProvider`・`DeviceAuthZProvider`・Logout の部品**（Issue ごとには直しているが、ファイル単位のレビューの記録は無い） |
| `SamlProviders`（高） | `AccountController.Saml2`（呼び出し側） | **`SamlProviders/*` 本体**（#445 はここ） |
| `Controllers`（高） | `AccountController.*`・`ManageController`・`OAuth2EndpointController`・`HomeController` | **`UsersAdminController`・`RolesAdminController`・`ErrorController`・`OAuth2ResourceServerController`**（#431 で一部） |
| `Extensions.FIDO`（高） | — | **全体**（C-47・C-32 は Issue ごとに直した） |
| `Util.Sts`・`Util.IdP`（中〜高） | `Util/Sts/Helper` | `Util/IdP`・`ClientDisplay`・`SigningJwkSet`（Issue ごとには直している） |
| `Password`（中〜高） | — | **全体** |
| `Data`（中〜高） | `CmnUserStore` | `UserStoreCore`・`CmnRoleStore`・`MemoryStoreList`（#325・#331 で一部） |
| `Manager`・`Co`（中） | — | `Co/Config*`（#294 の「Parameter、Const、Literal」） |

**次のレビューは、リスク「高」で「まだ見ていない」所から、機能単位（上の行）に回す。**
**レビューは別のモデル（`quality-reviewer`）で回し、指摘に判定を付けてから #294 で直す**（`QUALITY.common.md` 4 節）。

---

## 5. 本書の直し方

- **レビューを回したら、4 節の表の「まだ見ていない」から外し、#294（か、その単位の Issue）のコメントを示す**
- **3 節の点を直したら、行を消さずに「扱い」を「直した（コミット）」にする**
- 基準（1 節）を変えるなら、`11_CODING.md`・`QUALITY.md` と食い違わないかを見る（規約の本体は `11_CODING.md`）
