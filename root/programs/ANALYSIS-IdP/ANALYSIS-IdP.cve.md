# ANALYSIS-IdP.cve.md — 似た製品の過去の脆弱性を、MPAS の同じ口に当てた結果

対象: `root/programs` の IdP / STS 実装（認可サーバ・資源サーバの役と、ID 連携のクライアント・SP の役）と、その部品（Open棟梁 の `OpenTouryoAssemblies`） / 最終更新: 2026-12-29（#597 で作成。2 節の SAML の実装と、3 節の OIDC・OAuth の実装を当てた）

**ほかの実装で実際に起きた弱点（GitHub Advisory Database の advisory）を、1 行 1 advisory で、MPAS の同じ口・同じ判定に当てた結果を書く**（水平展開。#597）。
[`ANALYSIS-IdP.practice.md`](ANALYSIS-IdP.practice.md) の 8 節（似た製品の過去の脆弱性）の行の「当て方」は、本書を指す。
守る型は、[`ANALYSIS-IdP.threat.md`](ANALYSIS-IdP.threat.md) の 10 節の行（`THR-CVE-…`）にし、測るテストを付ける。

- **本書は公開ファイルである。** 未修正のセキュリティの弱点は書かない（[`../../../AGENTS.md`](../../../AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」）。当てて当たる型が見つかったら、行を書く前に人に報告する。**公開の Issue にしてよいと人が決めたものだけ、その Issue を指して書く**
- **advisory の要旨は、advisory の文面を日本語で短くしたもの。** 正は advisory である（GHSA の ID から <https://github.com/advisories> で引ける）
- 入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)

## 書き方

- **1 行 1 advisory。** 同じ型の advisory も、行を分ける（advisory の ID から引けるように）。取り下げた重複の advisory（Duplicate Advisory）も、検索に出たものは行にする
- **型**：advisory の弱点を、製品に依らない形で書く
- **MPAS の同じ口と判定**：MPAS（と部品）に、同じ口・同じ判定が在るか。在るなら、どこが守るか（MPAS のコード・Open棟梁 の部品・.NET）
- **判定**

  | 判定 | 意味 |
  |---|---|
  | 当たらない | MPAS に同じ口・同じ仕組みが無い（理由を書く） |
  | 守る（測る） | 同じ口が在り、守っていて、テストが測る |
  | 守る（測らない） | 同じ口が在り、守っているが、テストが測らない（理由を書く） |
  | 当たる | 同じ弱点が在る。直す Issue を書く |

- **テスト**：テストの識別子（[`../Tests/TESTCASES.md`](../Tests/TESTCASES.md)）。`RT-597.*` は #597 で足した
- **脅威**：threat.md の行。advisory の型が、既にある行に当たるなら、その行を書く

## 1. 調べ方

- **検索**：GitHub の REST API（`/advisories?ecosystem=<エコシステム>&affects=<パッケージ>`）で、パッケージごとに引き、GHSA の ID で重ねを除いた。検索は 2026-12-29
- **当て方**：advisory の文面から型を決め、MPAS（両版のコントローラ・`CommonLibrary`）と部品（Open棟梁 の SAML2・XML 署名の部品）のコードを読んで、同じ口・同じ判定が在るかを決めた。.NET の振る舞いに依るものは、手元の小さなプログラムで動かして確かめた（2026-12-29。.NET 10・`System.Security.Cryptography.Xml` 9.0.21）
- **測るテストが無い型は、テストを足した**（人の判断。#597）

| 節 | 製品 | 状態 |
|---|---|---|
| 2 | SAML の実装（ruby-saml・xmlseclibs・node-saml の系統・samlify・Sustainsys.Saml2・Keycloak の SAML の部品・pysaml2・xml-crypto） | 当てた（44 件） |
| 3 | OIDC・OAuth の実装（Duende IdentityServer・Spring Authorization Server・.NET の JWT の部品・node-oidc-provider） | 当てた（7 件。node-oidc-provider は 0 件） |
| 4 | Keycloak（SAML の部品のほか） | これから |

## 2. SAML の実装

**検索したパッケージ**（44 件。重複を除いた後）：`ruby-saml`（RubyGems）10 件、`robrichards/xmlseclibs`（Composer）4 件、`node-saml`・`@node-saml/node-saml`・`passport-saml`・`@node-saml/passport-saml`（npm。系統で重ねを除いて）6 件、`samlify`（npm）3 件、`Sustainsys.Saml2`・`Kentor.AuthServices`（NuGet）3 件、`org.keycloak:keycloak-saml-core`（Maven）7 件、`pysaml2`（pip）7 件、`xml-crypto`（npm）4 件。
`ITfoxtec.Identity.Saml2`（NuGet）・`python3-saml`（pip）は 0 件だった。**#597 の本文に無い `pysaml2`・`xml-crypto`・`Kentor.AuthServices` を足した**（`xml-crypto` は node-saml の系統が使う XML 署名の部品で、検証の越え方の型が多い）。
深刻度は、critical 14 件・high 20 件・medium 10 件。

**MPAS の口**：IdP の役（`/saml2request` の Redirect・POST）と、SP の役（ID 連携の ACS `/Account/IDFederationAssertionConsumerService`、自己テストの ACS）。
**XML の解析と署名の検証は、Open棟梁 の部品**（`SAML2Client.VerifyResponseWithReason`・`VerifyRequest`・`SignedXml2`）と .NET の `SignedXml` が受け持ち、**MPAS は、検証に渡す期待値（上流の Issuer・鍵・SP の entityID・ACS の URL・送った要求の ID・RelayState）と、検証の後の処理（使い切り・利用者の決め方）を受け持つ。**
**SAML のログアウト（Single Logout）・ECP・Artifact の Binding・暗号化した Assertion は、MPAS に無い**（コードを grep して確かめた）。

| advisory | 製品 | 深刻度 | 型 | MPAS の同じ口と判定 | 判定 | テスト | 脅威 |
|---|---|---|---|---|---|---|---|
| GHSA-x4h9-gwv3-r4m4 | `ruby-saml` | critical | 正規化（libxml2）が、読めない入力に空の文字列を返し、空のダイジェストで署名が合う | .NET の `SignedXml` で正規化し、例外は検証の失敗にする（部品の `SignedXml2.Verify`）。libxml2 を使わない | 当たらない | — | — |
| GHSA-9v8j-x534-2fx3 | `ruby-saml` | critical | 2 つの XML の解析器（REXML・Nokogiri）が、名前空間を違えて読む（解析器の差） | 署名の検証と値の読み出しを、同じ解析器（.NET の `XmlDocument`）で行う | 当たらない | — | THR-CVE-SAML-6 |
| GHSA-rrqh-93c8-j966 | `ruby-saml` | medium | 大きさの上限を確かめる前に、大きな応答を Base64 として確かめる（DoS） | POST の応答の大きさは、サーバの既定の上限で抑える（フォームの値は net10.0 の `FormOptions.ValueLengthLimit`・net48 の `maxRequestLength` の既定でおよそ 4 MB）。部品は大きさを見ない。ほかの POST の口と同じ扱い | 守る（測らない） | — | — |
| GHSA-754f-8gm6-c4r2 | `ruby-saml` | critical | 解析器の差（名前空間） | GHSA-9v8j-x534-2fx3 と同じ | 当たらない | — | THR-CVE-SAML-6 |
| GHSA-4vc4-m8qh-g8jm | `ruby-saml` | critical | 解析器の差（DOCTYPE） | 同じ解析器で読む。DTD を含む XML は、署名を確かめる前に断る（OpenTouryo#770） | 当たらない | `RT-529.2`・`RT-529.3` | THR-CVE-SAML-6・THR-CVE-SAML-8 |
| GHSA-92rq-c8cf-prrq | `ruby-saml` | high | 圧縮した SAML のメッセージを、上限なしに展開する（DoS） | **当たる。** Redirect Binding の展開（部品の `DeflateCompression.Decompress`）に、展開した後の大きさの上限が無い。IdP の役の要求の口・ID 連携の ACS で、署名を確かめる前に展開する。大きさは URL の長さの上限で抑えられている | 当たる（OpenTouryo#863） | — | THR-CVE-SAML-9 |
| GHSA-jw9c-mfg7-9rx2 | `ruby-saml` | critical | XPath の選び方の誤りで、署名を確かめた要素と別の要素を読む | 署名を確かめた要素と、値を読む要素が分かれる（XML Signature Wrapping）。部品は、署名した Response・Assertion の決まった位置から値を読み（OpenTouryo#769）、署名の参照は署名した要素の ID だけを指す | 守る（測る） | `RT-485.1`・`RT-529.1` | THR-CVE-SAML-7 |
| GHSA-r364-2pj4-pf7f | `ruby-saml` | critical | XPath に外からの値を入れる（XPath の挿し込み） | 部品の XPath は定数で、名前で引く口（`XmlLib.SelectSingleNodeByName`）は名前の形を確かめる。MPAS は XPath に外からの値を入れない | 当たらない | — | — |
| GHSA-x2fr-v8wf-8wwv | `ruby-saml` | high | DOM の辿り方と正規化の使い方の誤りで、署名を変えずに値を変える | 署名を確かめた要素と、値を読む要素が分かれる（XML Signature Wrapping） | 守る（測る） | `RT-485.1`・`RT-529.1` | THR-CVE-SAML-7 |
| GHSA-36p7-xjw8-h6f2 | `ruby-saml` | high | 1 つの署名が 2 つの要素を参照する（片方は暗号化した Assertion） | 部品は、参照が 1 つで、署名した要素の ID を指す署名だけを受ける（SAML Core 5.4.2）。暗号化した Assertion は受けない | 守る（測る） | `RT-597.1` | THR-CVE-SAML-4 |
| GHSA-4v26-v6cg-g6f9 | `robrichards/xmlseclibs` | high | 暗号化した要素（AES-GCM）の認証タグを確かめない | 暗号化した Assertion（`EncryptedAssertion`）を作らず、受けない | 当たらない | — | — |
| GHSA-c4cc-x928-vjw9 | `robrichards/xmlseclibs` | medium | 正規化（libxml2）の誤りで、署名を使い回せる | GHSA-x4h9-gwv3-r4m4 と同じ | 当たらない | — | — |
| GHSA-2g98-f9jv-w8c5 | `robrichards/xmlseclibs` | high | XPath の挿し込み | GHSA-r364-2pj4-pf7f と同じ | 当たらない | — | — |
| GHSA-pqm6-cgwr-x6pf | `robrichards/xmlseclibs` | high | 署名の検証の誤り（型の詳細は advisory に無い） | 署名の検証の越え方の型（付け替え・知らない鍵・方式の取り違えなど）を、ACS の結果で測る | 守る（測る） | `RT-485.1`・`RT-597.1` | THR-CVE-SAML-1・THR-CVE-SAML-7 |
| GHSA-m837-g268-mmv7 | `node-saml`・`@node-saml/node-saml` | critical | 署名を確かめていない元の文書から Assertion を読む | 署名を確かめた要素と、値を読む要素が分かれる（XML Signature Wrapping） | 守る（測る） | `RT-485.1`・`RT-529.1` | THR-CVE-SAML-7 |
| GHSA-5p8w-2mvw-38pv | `node-saml` | high | 根の要素が 2 つある文字列で、署名を確かめる根と値を読む根が分かれる | .NET の `XmlDocument` は、根が 2 つの文字列を読まない（読めない応答として断る） | 守る（測る） | `RT-597.1` | THR-CVE-SAML-5 |
| GHSA-m974-647v-whv7 | `node-saml`・`@node-saml/node-saml`・`passport-saml`・`@node-saml/passport-saml` | high | 同上（根の要素が 2 つ） | 同上 | 守る（測る） | `RT-597.1` | THR-CVE-SAML-5 |
| GHSA-4mxg-3p6v-xgq3 | `@node-saml/node-saml`・`passport-saml`・`@node-saml/passport-saml` | critical | GHSA-m837-g268-mmv7 と同じ型（先の修正の漏れ） | 署名を確かめた要素と、値を読む要素が分かれる（XML Signature Wrapping） | 守る（測る） | `RT-485.1`・`RT-529.1` | THR-CVE-SAML-7 |
| GHSA-vx8m-6fhw-pccw | `@node-saml/node-saml` | medium | POST の LogoutRequest の時刻（`NotOnOrAfter`）を確かめない | SAML のログアウト（Single Logout）の口が無い。IdP の役の AuthnRequest の `IssueInstant` は確かめる | 当たらない | `RT-484.2`（AuthnRequest の時刻） | — |
| GHSA-5379-r78w-42h2 | `passport-saml` | medium | 署名した要素の参照に、上限なしに変換（Transform）を付けられる（DoS） | .NET の `SignedXml` は、参照の変換を処理する前に SignedInfo の署名を確かめ、変換は既定の許可リストに限る（XSLT は使えない）。手元で、変換を 5,000 個足した参照が、30 ミリ秒で断られることを確かめた（2026-12-29） | 守る（測らない） | — | — |
| GHSA-34r5-q4jw-r36m | `samlify` | high | 雛形の置換で、属性の値（`AttributeValue`）に XML を挿し込み、IdP に署名させる | IdP の役は、属性の値を DOM の文字列として入れる（部品の `SAML2Attributes.AppendStatement`）。NameID も DOM で入れ、`<`・`&` を含むメアドでは Assertion を作らない（#390） | 守る（測る） | `RT-390.1`〜`.3` | THR-HIST-C62-1 |
| GHSA-r683-v43c-6xqv | `samlify` | critical | 署名を確かめた要素と、値を読む要素が分かれる（XML Signature Wrapping） | 署名を確かめた要素と、値を読む要素が分かれる（XML Signature Wrapping） | 守る（測る） | `RT-485.1`・`RT-529.1` | THR-CVE-SAML-7 |
| GHSA-8jjf-w7j6-323c | `samlify` | high | 署名を確かめた要素と、値を読む要素が分かれる（XML Signature Wrapping）（別の利用者名で使い回す） | 署名を確かめた要素と、値を読む要素が分かれる（XML Signature Wrapping） | 守る（測る） | `RT-485.1` | THR-CVE-SAML-7 |
| GHSA-fv2h-753j-9g39 | `Sustainsys.Saml2`・`Kentor.AuthServices` | high | IdP の `Issuer` の確かめが足りず、ある IdP の応答を別の IdP の応答として受ける | 開始で控えた上流の Issuer と鍵だけで確かめる（#291・#449） | 守る（測る） | `RT-485.2`・`RT-597.1`・`RT-449.3` | THR-CVE-SAML-1・THR-CVE-SAML-10 |
| GHSA-9475-xg6m-j7pw | `Sustainsys.Saml2` | medium | SubjectConfirmation の Method（bearer）を確かめない | 部品が bearer でない Assertion を断る（OpenTouryo#798） | 守る（測る） | `RT-485.2` | THR-CVE-SAML-10 |
| GHSA-g6j2-ch25-5mmv | `Sustainsys.Saml2` | high | 応答の送り直しを見分けない | 送った要求の ID を使い切りにする（#533） | 守る（測る） | `RT-533.1` | THR-ASVS-6.8.3 |
| GHSA-p5mv-gj8j-xqgf | `org.keycloak:keycloak-saml-core` | high | 作った XML で、CPU を使い切らせる（DoS。型の詳細は advisory に無い） | DTD・実体を含む XML は、展開せずに断る（OpenTouryo#770） | 守る（測る） | `RT-484.7`・`RT-529.2` | THR-CVE-SAML-8 |
| GHSA-xv6h-r36f-3gp5 | `org.keycloak:keycloak-saml-core` | medium | SAMLRequest を、上限なしに展開する（DoS） | GHSA-92rq-c8cf-prrq と同じ | 当たる（OpenTouryo#863） | — | THR-CVE-SAML-9 |
| GHSA-wmxr-6j5f-838p | `org.keycloak:keycloak-saml-core` | high | 署名の無い Response の中の、暗号化した Assertion を確かめない（GHSA-794g-x443-36f7 の重複） | 暗号化した Assertion を受けない。Assertion だけを署名した応答は、署名した Assertion から値を読む | 当たらない | `RT-529.1`（Assertion だけを署名した応答） | — |
| GHSA-xgfv-xpx8-qhcr | `org.keycloak:keycloak-saml-core` | high | 署名の対象を、`Reference` ではなく署名の位置で決める | 部品は、`Reference` の URI が署名する要素の ID を指し、署名がその要素の直下に在ることを確かめる | 守る（測る） | `RT-485.1`・`RT-529.1` | THR-CVE-SAML-7 |
| GHSA-4xx7-2cx3-x473 | `org.keycloak:keycloak-saml-core` | medium | GHSA-xgfv-xpx8-qhcr の重複 | 同上 | 守る（測る） | `RT-485.1`・`RT-529.1` | THR-CVE-SAML-7 |
| GHSA-q2gp-gph3-88x9 | `org.keycloak:keycloak-saml-core` | high | SAML の protocol mapper に、スクリプトを上げられる（管理の機能） | 管理の画面で、スクリプトを上げる機能が無い | 当たらない | — | — |
| GHSA-4pc7-vqv5-5r3v | `org.keycloak:keycloak-saml-core` | high | ECP の Binding が、認証のフローを飛ばす | ECP（PAOS・SOAP）の Binding が無い | 当たらない | — | — |
| GHSA-m269-wj6g-c459 | `pysaml2` | critical | XML の外部実体（XXE） | DTD を含む XML を断り、外部の資源を取りに行かない（OpenTouryo#770） | 守る（測る） | `RT-484.7`・`RT-529.2`・`RT-529.3` | THR-CVE-SAML-8 |
| GHSA-5p3x-r448-pc62 | `pysaml2` | medium | 文書の中の鍵（`KeyInfo`）を、どれでも受けて検証する | 検証の鍵は、上流の設定の鍵だけ（#291）。`KeyInfo` は使わない | 守る（測る） | `RT-597.1` | THR-CVE-SAML-1 |
| GHSA-f4g9-h89h-jgv9 | `pysaml2` | medium | スキーマで確かめないので、壊した要素の中の署名で検証が通る | 部品が、要素の数と位置を確かめる（`SAML2Bindings.VerifyByXPath`） | 守る（測る） | `RT-485.1` | THR-CVE-SAML-7 |
| GHSA-qf7v-8hj3-4xw7 | `pysaml2` | high | 署名が enveloped かを確かめない（XML Signature Wrapping） | 部品は、署名した要素の直下の署名だけを見る | 守る（測る） | `RT-485.1` | THR-CVE-SAML-7 |
| GHSA-cq94-qf6q-mf2h | `pysaml2` | medium | 暗号化の IV を使い回す | 暗号化した Assertion を作らない | 当たらない | — | — |
| GHSA-c2vx-49jm-h3f6 | `pysaml2` | high | XML の外部実体（XXE） | GHSA-m269-wj6g-c459 と同じ | 守る（測る） | `RT-484.7`・`RT-529.2`・`RT-529.3` | THR-CVE-SAML-8 |
| GHSA-924m-4pmx-c67h | `pysaml2` | critical | Python の最適化（`-O`）で `assert` の確かめが消え、どのパスワードも通る | Python 固有（.NET に当たる仕組みが無い） | 当たらない | — | — |
| GHSA-x3m8-899r-f7c3 | `xml-crypto` | critical | `DigestValue` の中のコメントで、ダイジェストを読み違える | .NET の `SignedXml` は、`DigestValue` の文字列の全体（コメントを除く）で照らす | 守る（測る） | `RT-597.1` | THR-CVE-SAML-3 |
| GHSA-9p8x-f768-wp2g | `xml-crypto` | critical | SignedInfo の参照が複数あると、署名していない要素を署名したと取り違える | 部品は、参照が 1 つだけの署名を受ける（SAML Core 5.4.2） | 守る（測る） | `RT-597.1` | THR-CVE-SAML-4 |
| GHSA-2xp3-57p7-qf4v | `xml-crypto` | critical | 署名した者を確かめず、`KeyInfo` の証明書で検証する | GHSA-5p3x-r448-pc62 と同じ | 守る（測る） | `RT-597.1` | THR-CVE-SAML-1 |
| GHSA-c27r-x354-4m68 | `xml-crypto` | high | HMAC の署名を、公開鍵（証明書）を鍵にして通す（鍵の取り違え） | 部品は、署名の方式を RSA（rsa-sha256・384・512）に限る（OpenTouryo#822） | 守る（測る） | `RT-597.1` | THR-CVE-SAML-2 |

**集計**：当たらない 14 件・守る 28 件（うち測らない 2 件）・当たる 2 件。

- **当たる 2 件**（GHSA-92rq-c8cf-prrq・GHSA-xv6h-r36f-3gp5）は、部品の展開の処理に在るので、Open棟梁 で直す（OpenTouryo#863。公開の Issue にすることは人が決めた）。直ったら、MPAS で部品を更新し、threat.md の `THR-CVE-SAML-9` を測るにする
- **#597 で足したテストは `RT-597.1`**（ID 連携の ACS。両版 × 上流 2 つ（MPAS・Keycloak））。知らない鍵・ほかの上流の鍵・HMAC・`DigestValue` のコメント・参照が 2 つ・根が 2 つ、の 6 つの型で、サインインしないことを測る。**型の判定は部品と .NET にあり、MPAS が受け持つのは検証に渡す鍵**なので、部品の更新で検証が緩まっても気付けるよう、ACS の結果で測る
- **IdP の役の口**（`/saml2request`）に当たる型（DTD・XXE・XML Signature Wrapping・`Destination`・時刻）は、`RT-484.*`・`RT-392.*`・`RT-529.2` が測る。**`RT-597.1` の 6 つの型は、SP の役の口だけで測った**（IdP の役の POST の要求の署名も、同じ部品の `SignedXml2.Verify` で確かめる。Redirect の要求は、クエリの署名で確かめる）

## 3. OIDC・OAuth の実装

**検索したパッケージ**（7 件）：`Duende.IdentityServer`（NuGet）2 件、`System.IdentityModel.Tokens.Jwt`・`Microsoft.IdentityModel.JsonWebTokens`（NuGet。同じ 2 件が両方に載る）2 件、`org.springframework.security:spring-security-oauth2-authorization-server`（Maven）3 件。
`Microsoft.IdentityModel.Tokens`（NuGet）と `oidc-provider`（npm。node-oidc-provider）は 0 件だった。**node-oidc-provider は、当てる advisory が無い**（#597 の本文の候補の 1 つ）。
深刻度は、medium 6 件・low 1 件。

**MPAS の口**：認可サーバの口（`/authorize`・`/token`・`/par`・`/ros` など）、トークンを受ける口（`/userinfo`・動的登録の口・`/ciba_result`・`/SetDeviceToken`・`/2fa_result`・`/TestResource`）、サインインの画面。
**MPAS は、.NET の JWT の部品（`System.IdentityModel.Tokens.Jwt` など）で JWT を確かめない**（Open棟梁 の部品で確かめる。部品は推移の依存として入っており、版は net48 版が 8.15.0、net10.0 版が 8.16.0）。**MPAS は JWE を受けない**（出す ID トークンを暗号化するだけ。部品の `JWE.Decrypt` は `zip` を持つ JWE を断る。OpenTouryo#818）。

| advisory | 製品 | 深刻度 | 型 | MPAS の同じ口と判定 | 判定 | テスト | 脅威 |
|---|---|---|---|---|---|---|---|
| GHSA-ff4q-64jc-gx98 | `Duende.IdentityServer` | medium | 外の URL を、ローカルの戻り先と判定し、サインインの画面などの後にそこへ送る（オープン リダイレクタ） | 両版のサインインの画面・ID 連携・2FA の画面は、戻り先を `Url.IsLocalUrl` で確かめ、ローカルでなければ Home へ送る（advisory が回避の手立てに挙げる関数）。**net48 版の `IsLocalUrl` は制御文字を見ず、タブを挟んだ `/\t/host` をローカルと判定するが、リダイレクトで `/%09/host` に符号化するので、ブラウザはこのサイトのパスとして読む**（`~//host` は、このサイトのパス `/host` になる。どちらも 2026-12-29 に E2E で確かめた） | 守る（測る） | `RT-597.3`・`RT-488.16` | THR-CVE-OIDC-2 |
| GHSA-v9xq-2mvm-x8xc | `Duende.IdentityServer` | low | プロトコルの口とは別の口（ローカル API）の認証が、DPoP のトークンの `cnf` を確かめず、漏れたトークンを鍵なしで使わせる | トークンを受ける口は、どれも縛りの確かめ（`CmnAccessToken.VerifyDPoPBinding`・`VerifyCertificateBinding`）を呼ぶ（両版のコントローラを grep して確かめた）。`/ciba_result`・`/SetDeviceToken`・`/2fa_result` は、認証デバイスのクライアントのトークンを使うので、E2E では測っていない（同じ確かめを同じ形で呼ぶことは、コードを読んで確かめた） | 守る（測る） | `RT-311.6`・`RT-425.2`・`RT-597.2` | THR-CVE-OIDC-1 |
| GHSA-59j7-ghrg-fj52 | `System.IdentityModel.Tokens.Jwt`・`Microsoft.IdentityModel.JsonWebTokens` | medium | 圧縮率の高い JWE を、上限なしに展開する（DoS） | MPAS は JWE を受けない。部品の版は修正版（7.1.2）より新しい | 当たらない | — | — |
| GHSA-8g9c-28fc-mcx2 | `Microsoft.IdentityModel.JsonWebTokens`・`System.IdentityModel.Tokens.Jwt` | medium | GHSA-59j7-ghrg-fj52 の重複（取り下げ） | GHSA-59j7-ghrg-fj52 と同じ | 当たらない | — | — |
| GHSA-4r8w-73jc-3m7q | `spring-security-oauth2-authorization-server` | medium | 認可エンドポイントが `request_uri` を十分に確かめず、誤った `request_uri` と確かめていない `redirect_uri` の要求で、任意のサイトへ送る | `request_uri` を引けない（この OP の `urn:` でない・預けていない・期限切れ・使用済み）なら、`redirect_uri` を照合する前に断り、RP へ返さずエラー画面にする（#362。両版の `OverwriteByRequestObject`） | 守る（測る） | `RT-597.4`・`RT-188.4`・`RT-362.1` | THR-CVE-OIDC-3 |
| GHSA-vj7f-9q44-g5xv | `spring-security-oauth2-authorization-server` ほか | medium | 秘密の値を、定数時間でない比べ方（`String.equals`）で比べ、時間の差から割り出させる | `client_secret`・登録の秘密・パスワードと回復コードのハッシュは、部品の `FixedTimeComparer` で比べる（#459・#564・#575）。PKCE の照合（部品の `OAuth2AndOIDCSpec.VerifyPkce`）は定数時間ではないが、S256 はハッシュの値を比べ（時間の差から `code_verifier` は割り出せない）、plain は認可要求に出ている値と比べる（RFC 7636 §7.2）。偽造防止のトークンは、ASP.NET の部品が比べる | 守る（測らない） | — | THR-OIDC-16.12-1 |
| GHSA-x637-x8p3-5p22 | `spring-security-oauth2-authorization-server` | medium | コンフィデンシャル クライアントの PKCE のダウングレード（`code_challenge` を付けた認可の `code` を、`code_verifier` なしで引き換えさせる） | `code_challenge` を付けた認可の `code` は、クライアント認証が通っても、`code_verifier` が無ければ断る（RFC 7636 §4.6。#245） | 守る（測る） | `RT-245.3` | THR-CVE-OIDC-4 |

**集計**：当たらない 2 件・守る 5 件（うち測らない 1 件）・当たる 0 件。

- **#597 で足したテストは `RT-597.2`〜`.4`**（`AdvisoryTypeTests`。両版）。動的登録の口の DPoP の縛り、サインインの後の外の戻り先（7 つの形）、引けない・外部の `request_uri` と攻撃者の `redirect_uri`。**どれも、MPAS は守っていたが、測るテストが無かった**（同じ型を、ほかの口か、登録した `redirect_uri` だけで測っていた）
- **時間の差（GHSA-vj7f-9q44-g5xv）は、E2E では測れない**（`THR-OIDC-16.12-1` と同じ）

## 4. Keycloak

これから（#597 の区切り 3）。`org.keycloak:keycloak-saml-core` の 7 件は 2 節に書いた。
