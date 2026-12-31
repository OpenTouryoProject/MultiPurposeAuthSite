# ANALYSIS-IdP.cve.md — 似た製品の過去の脆弱性を、MPAS の同じ口に当てた結果

対象: `root/programs` の IdP / STS 実装（認可サーバ・資源サーバの役と、ID 連携のクライアント・SP の役）と、その部品（Open棟梁 の `OpenTouryoAssemblies`） / 最終更新: 2026-12-31（#639 で GHSA-83x4-9cwr-5487 の行に、ID 連携だけでサインインさせるドメインを足した。#633 で GHSA-83x4-9cwr-5487 の行に ID 連携の上流ごとの印を足した。#597 で作成。2 節の SAML の実装、3 節の OIDC・OAuth の実装、4 節の Keycloak を当てた。#624 で GHSA-959q-32g8-vvp7・GHSA-qgm9-232x-hwpx を、#625 で GHSA-3p62-6fjh-3p5h・GHSA-8rmm-gm28-pj8q を、#627 で GHSA-895x-rfqp-jh5c を、#628 で GHSA-83x4-9cwr-5487 を、#626 で GHSA-2935-2wfm-hhpv を、#635 で GHSA-92rq-c8cf-prrq・GHSA-xv6h-r36f-3gp5 を「守る」にした）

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
  | 当たる（受け入れた） | 同じ性質が在るが、人が方針として受け入れた（理由と、決めた Issue を書く） |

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
| 4 | Keycloak（SAML の部品のほか） | 当てた（180 件） |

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
| GHSA-92rq-c8cf-prrq | `ruby-saml` | high | 圧縮した SAML のメッセージを、上限なしに展開する（DoS） | **当たる。** Redirect Binding の展開（部品の `DeflateCompression.Decompress`）に、展開した後の大きさの上限が無い。IdP の役の要求の口・ID 連携の ACS で、署名を確かめる前に展開する。**OpenTouryo#863 で、部品が展開した後の大きさに上限（既定 256 KB）を持ち、超えたものを読めないものとして断る**（#635 で部品を更新した） | 守る（測る） | `RT-635.1`・`RT-635.2`・`RT-635.3` | THR-CVE-SAML-9 |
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
| GHSA-xv6h-r36f-3gp5 | `org.keycloak:keycloak-saml-core` | medium | SAMLRequest を、上限なしに展開する（DoS） | GHSA-92rq-c8cf-prrq と同じ | 守る（測る） | `RT-635.1` | THR-CVE-SAML-9 |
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

**集計**：当たらない 14 件・守る 30 件（うち測らない 2 件）・当たる 0 件。

- **当てた時点で当たった 2 件**（GHSA-92rq-c8cf-prrq・GHSA-xv6h-r36f-3gp5）は、部品の展開の処理に在ったので、Open棟梁 で直した（OpenTouryo#863。公開の Issue にすることは人が決めた）。**#635 で MPAS の部品を更新し、`RT-635.*` で測るようにした**（threat.md の `THR-CVE-SAML-9` を「測る」にした）。**net48 版（IIS Express）の応答の口は、クエリ文字列の長さの上限（既定 2048 バイト）で前段が先に断る**ので、部品の上限は net10.0 版で測る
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

**検索したパッケージ**：`org.keycloak:keycloak-core`・`org.keycloak:keycloak-services`・`org.keycloak:keycloak-saml-core`（Maven）。重ねを除いた 187 件のうち、**`keycloak-saml-core` の 7 件は 2 節に書いた**ので、本節は 180 件（2018-10〜2026-11 の公表）。
advisory は、ほかのパッケージ（`keycloak-server-spi-private`・`keycloak-policy-enforcer`・`keycloak-saml-adapter-core`・`keycloak-ldap-federation`・`keycloak-model-jpa`・`keycloak-common`）にも掛かるものがある。
深刻度は、critical 6 件・high 51 件・medium 102 件・low 21 件。

**MPAS の口**：認可サーバの口・トークンを受ける口・動的登録の口・サインインと利用者の管理の画面・ID 連携の戻り（OIDC・SAML2）・SAML2 の IdP の役。
**Keycloak にあって MPAS に無い機能**は、まとめて「当たらない」とし、理由に機能の名前を書いた（人の判断。#597）。

| 機能 | MPAS |
|---|---|
| 管理コンソール・管理の REST API・細かい管理の権限（FGAP）・realm | 無い（管理画面は MVC の画面で、ロールで閉じるだけ） |
| LDAP・Kerberos・利用者の連携（User Federation） | 無い（STS 専用モードの外のストアは、配備が作る `IExternalUserDirectory`） |
| テーマ（テンプレートの差し替え） | 無い |
| UMA・認可サービス（Authorization Services）・Policy Enforcer（アダプタ） | 無い |
| Organizations | 無い |
| Token Exchange・Docker の登録の口・Session Management（`check_session_iframe`）・SAML のログアウト・ECP | 無い（コードを grep して確かめた） |

**当て方**：180 件を 4 つの組に分け、組ごとに、advisory の文面と MPAS のコードを読んで当てた（サブ エージェント 4 つ。組 1〜4）。当たる疑いと、判定に自信の無い行は、主が読み直し、次のものは動かして確かめた（2026-12-29。一時的な E2E のテスト。確かめた後に消した）。

| 確かめたこと | 結果 |
|---|---|
| `Host` を偽った「パスワードの失念」の要求（GHSA-959q-32g8-vvp7） | net10.0 版は、偽ったホストを指すリセットのリンクを送った（**当たる。#624**）。net48 版（IIS Express）は、バインドに無いホスト名を 400 で断った |
| 同時に送ったサインインの試み（GHSA-gc7q-jgjv-vjr2） | 上限 20 の利用者に 80 回を同時に送ると、照合して断ったのは 19 回（守る） |
| `exp` が 10 年後の `client_assertion`（GHSA-2935-2wfm-hhpv） | 両版で受けた（**当たる。#626**） |
| net48 版の利用者の画面の `Cache-Control`（GHSA-8xj2-47xw-q78c） | 両版とも `no-store`（守る。`RT-597.7` で測る） |

**判定を人が決めたもの**：当たる型は、人の承認を受けて公開の Issue にした（#624〜#628・#630）。方針として受け入れたものは「当たる（受け入れた）」と書き、理由を書いた。

| advisory | 製品 | 深刻度 | 型 | MPAS の同じ口と判定 | 判定 | テスト | 脅威 |
|---|---|---|---|---|---|---|---|
| GHSA-w6gv-3r3v-gwgj | `keycloak-core` | medium | JWS の HMAC の検証を、定数時間でない比べ方で行う | MPAS は HMAC の JWS を受けない（`none`・`HS*` は検証の失敗。`client_secret_jwt` の口も無い） | 当たらない | — | — |
| GHSA-778x-2mqv-w6xw | `keycloak-core` | medium | サービス アカウントが、管理の REST API で別の realm の利用者を消せる | 管理の REST API・realm が無い | 当たらない | — | — |
| GHSA-qgm9-232x-hwpx | `keycloak-core` | medium | GHSA-959q-32g8-vvp7 の重複 | GHSA-959q-32g8-vvp7 と同じ | 守る（測る） | `RT-624.1`・`RT-624.2`・`RT-624.3` | THR-CVE-KC-5 |
| GHSA-95m6-mjh3-58gm | `keycloak-core` | high | 認証の流れの状態を URL で運び、攻撃者のセッションでサインインさせる | サインインの結果は、サインインしたブラウザの Cookie だけに付く。サインインのたびにセッションを作り直す（`InitSessionAfterlogin`）。プッシュの 2FA は試みに結び付ける（#560） | 守る（測る） | `RT-294.8`・`RT-560.1` | THR-ASVS-7.2.4・THR-ASVS-6.6.2 |
| GHSA-jc6q-27mw-p55w | `keycloak-core` | high | SAML の LogoutRequest の解析が止まらなくなる | SAML のログアウトの口が無い | 当たらない | — | — |
| GHSA-c77r-6f64-478q | `keycloak-core` | medium | SAML の値の `${…}` をシステム プロパティに置き換え、`InResponseTo` で漏らす | .NET の `XmlDocument` に置き換えの仕組みが無い。要求の ID は NCName の形だけを使う（#390） | 当たらない | — | — |
| GHSA-h7j7-pw3v-3v3x | `keycloak-core` | medium | クラスタで期限切れのセッションの置き換えが止まらなくなる | ノードの間でセッションを複製する仕組みが無い | 当たらない | — | — |
| GHSA-959q-32g8-vvp7 | `keycloak-core` | medium | パスワードのリセットのリンクを、要求の Host から作る | 両版のパスワードのリセット・メアドの確認（登録）・メアドの変更の確認のメールのリンクは、設定のサイトの URL（`OAuth2AuthorizationServerEndpointsRootURI`）＋ アプリの中のパスで作る（`MailLink`）。**#624 で直した**（それまでは要求の `Host` で作り（`Url.Action(…, protocol: Request.Scheme)`）、net10.0 版は、`Host` を偽った要求で、偽ったホストを指すリンクを本人に送った） | 守る（測る） | `RT-624.1`・`RT-624.2`・`RT-624.3` | THR-CVE-KC-5 |
| GHSA-r32r-3977-cgc3 | `keycloak-core` | high | QR コードを作る口の `size` で資源を使い切らせる | QR コードはブラウザで描く。サーバに口が無い | 当たらない | — | — |
| GHSA-gf2j-7qwg-4f5x | `keycloak-core` | high | SAML の ACS が Assertion の期限を見ず、送り直しを受ける | 部品が `NotBefore`・`NotOnOrAfter` を確かめる。送り直しも使い切り（#533） | 守る（測る） | `RT-485.2`・`RT-533.1` | THR-ASVS-6.8.3 |
| GHSA-gc52-xj6p-9pxp | `keycloak-core` | medium | アクセス トークン・ID トークンを、セッションの Cookie として使える | 認証 Cookie は枠組みが暗号化したチケットだけを受ける | 当たらない | — | — |
| GHSA-38cg-gg9j-q9j9 | `keycloak-core` | medium | X.509 の認証が、CRL の署名を確かめない | CRL を取りに行かない。X.509 で利用者を認証する口も無い | 当たらない | — | — |
| GHSA-4fgq-gq9g-3rw7 | `keycloak-core` | medium | SAML の ID 連携が、署名を外した応答を受ける | 署名の無い応答は部品が断る | 守る（測る） | `RT-529.1`・`RT-484.1` | THR-ASVS-6.8.2 |
| GHSA-p5xp-6vpf-jwvh | `keycloak-core` | high | 利用者の画面（Account Console）の CSRF | 両版の `/Manage/*` の POST は、どれも `[ValidateAntiForgeryToken]`（数を数えた） | 守る（測る） | `RT-568.1`・`RT-294.81`・`RT-359.5`・`RT-294.15` | THR-ASVS-3.5.1 |
| GHSA-xfqh-7356-vqjj | `keycloak-core` | medium | 中の用途の口を外から呼べる | テスト用の口は `IsDebug`・`IsLockedDownTestEndpoints` で閉じ、ルートを張らない（E2E は開けて回す） | 守る（測らない） | — | THR-ASVS-3.5.4 |
| GHSA-8vf3-4w62-m3pq | `keycloak-core` | medium | 登録した URL をスキームを確かめずに画面のリンクに出す（XSS） | 画面に出す URL は https の絶対 URI に限る（#427）。form_post は http・https だけ（#433） | 守る（測る） | `RT-427.3`・`RT-433`・`RT-459.1` | THR-ASVS-3.2.2 |
| GHSA-6pmv-7pr9-cgrj | `keycloak-core` | critical | オペレータが作る管理者のパスワードが、配備し直しても同じ | オペレータが無い。管理者のパスワードは設定で決め、穴埋めのままなら作らない（#567） | 当たらない | — | — |
| GHSA-3gg7-9q2x-79fc | `keycloak-core` | medium | 画面の応答にセキュリティ ヘッダが無い（枠に入れさせる） | すべての応答に `SecurityHeaders`（#565・#475） | 守る（測る） | `RT-565.1`・`RT-576.1`・`RT-475.1` | THR-ASVS-3.4.4・THR-ASVS-3.4.6 |
| GHSA-xf46-8vvp-4hxx | `keycloak-core` | medium | パスワードの変更で、今のパスワードを確かめない | 両版の変更は `ChangePasswordAsync(今のパスワード, 新しいパスワード)` で、今のパスワードが違えば断る | 守る（測る） | `RT-597.5` | THR-ASVS-6.2.3 |
| GHSA-q6w2-89hq-hq27 | `keycloak-core` | critical | 利用者の値を符号化せずスクリプトで扱う（自己 XSS） | Razor の符号化（`Html.Raw` は 0 件）。`innerHTML` を使わない（#558）。CSP（#576） | 守る（測らない） | — | THR-ASVS-3.2.2・THR-ASVS-3.4.3 |
| GHSA-4gf2-xv97-63m2 | `keycloak-core` | medium | ID 連携の後の OTP の失敗が総当たりの数えに入らない | ID 連携の後の 2FA は同じ 2FA の画面（#562）で、部品が失敗を数える | 守る（測る） | `RT-294.11`・`RT-562.2` | THR-ASVS-6.3.1 |
| GHSA-7m27-3587-83xf | `keycloak-core` | high | realm の管理者がポリシーにスクリプトを入れる | スクリプトを動かす機能が無い | 当たらない | — | — |
| GHSA-c9x9-xv66-xp3v | `keycloak-core` | high | view-profile のロールで Account の Resources を操作 | UMA が無い | 当たらない | — | — |
| GHSA-83x4-9cwr-5487 | `keycloak-services` | high | 登録を止めていても、管理の REST API で利用者を作れる | 管理の REST API は無い。**ただ、同じ形（止めたはずの登録が別の口で通る）が在る**：`EnableSignupProcess=false` は、サインアップの画面と、外部ログインで初めての利用者を作ることを閉じる（**#628 で直した**。それまでは画面だけを閉じ、外部ログインは初めての利用者を作っていた）。**ID 連携（管理者が登録した上流）は、この設定で閉じない**と設定の説明と 13_CONFIGURATION.md に書いた。**上流ごとに作ることを閉じる印（上流の登録の `create_users`）は #633 で足した**（事前に登録する手段は、管理画面だけ）。**事前に登録した利用者が下流でパスワードを決めて上流を通らずに入ることは、上流の登録の `email_domains` で止める**（#639） | 守る（測る） | 単体 `ExternalSignInSignupTests`（E2E には外部ログインの相手が無い）・`IdFederationCreateUsersTests`・`IdFederationEmailDomainsTests`、E2E `RT-633.*`（net10.0 版の下流コンテナ）・`RT-639.*` | THR-CVE-KC-9・THR-CVE-KC-10 |
| GHSA-m6mm-q862-j366 | `keycloak-common`・`keycloak-core` | high | 型を確かめずに直列化を戻す | 型を運ぶ直列化を使わない | 当たらない | — | — |
| GHSA-484q-784p-8m5h | `keycloak-server-spi-private`・`keycloak-services` | medium | `redirect_uri` に `javascript:` を登録でき XSS | form_post は http・https だけ（#433）。ほかの URI の項目は http・https（#459） | 守る（測る） | `RT-433`・`RT-459.1` | THR-ASVS-3.2.2 |
| GHSA-6xp6-fmc8-pmmr | `keycloak-core` | high | 一時フォルダを先に作られ中身を読まれる | 一時フォルダに書かない | 当たらない | — | — |
| GHSA-m9cj-v55f-8x26 | `keycloak-core` | high | 利用者が自分の属性を書き換え、NameID にしてほかの利用者を装う | NameID は Id・PPID・確認したメアド | 守る（測る） | `RT-277.6`・`RT-294.61`・`RT-544.1` | THR-ASVS-10.3.3 |
| GHSA-xpgc-j48j-jwv9 | `keycloak-core` | medium | POST の値を反射する XSS | q6w2 と同じ | 守る（測らない） | — | THR-ASVS-3.4.3 |
| GHSA-75p6-52g3-rqc8 | `keycloak-services` | critical | Token Exchange で任意のクライアント向けのトークンに替える | Token Exchange が無い | 当たらない | — | — |
| GHSA-f32v-vf79-p29q | `keycloak-core` | medium | 権限なしに master の realm に利用者を足す | realm・FGAP が無い | 当たらない | — | — |
| GHSA-pf38-cw3p-22q9 | `keycloak-services` | medium | IDN ホモグラフで紛らわしい利用者を登録 | 利用者名の一意を、NFC と大文字への変換でしか見ないので、紛らわしい文字の名前は別の名前として通る。**効くのは、管理者が利用者名を見て権限を与える場面だけ**（サインイン・トークン・NameID は `Users.Id` かメアドで決まる）。英数字に絞りたい配備は、雛形の `AllowOnlyAlphanumericUserNames` で絞れる。人の判断で受け入れた（紛らわしい文字の照合（UTS #39）は、表の保守に見合わない） | 当たる（受け入れた） | — | — |
| GHSA-mwm4-5qwr-g9pf | `keycloak-services` | low | 同じ型 | GHSA-pf38-cw3p-22q9 と同じ | 当たる（受け入れた） | — | — |
| GHSA-3qh2-mccc-q5m6 | `keycloak-core` | medium | 戻り先を正規化する前に照合し、オープン リダイレクタになる | 正規化せず完全一致。サインインの後は `Url.IsLocalUrl` | 守る（測る） | `RT-486.1`・`RT-245.4`・`RT-232.4`・`RT-597.3` | THR-RFC9700-4.1-1・THR-CVE-OIDC-2 |
| GHSA-xvv8-8wh9-9fh2 | `keycloak-saml-adapter-core`・`keycloak-services` | medium | SAML で期限切れの証明書を受ける | MPAS は、管理者が登録した鍵（設定の `.cer`・上流のメタデータ）を信頼の根拠とし、証明書の期限も連鎖も見ない（`CmnSaml2Response.RsaFromCerFile`）。**SAML V2.0 Metadata Interoperability Profile §2.6.1 は、鍵の受け入れに証明書の情報で追加の基準を当ててはならない（MUST NOT）とする**ので、方針として当たらないとした（人の判断）。鍵の入れ替えは、メタデータか `.cer` の差し替えで行う | 当たらない | — | — |
| GHSA-xr6q-qqx7-553g | `keycloak-services` | high | 外部ログインの戻りに CSRF の防ぎが無い | 控えた `state`・`RelayState`・`InResponseTo` と照らし、無ければ断る（#449） | 守る（測る） | `RT-449.2`・`RT-449.3` | THR-RFC9700-4.7-2・THR-ASVS-10.2.1 |
| GHSA-237q-6hjp-pchq | `keycloak-services` | medium | CSRF で OTP の端末を消させる | 偽造防止のトークン付きの POST で、今のパスワードも確かめる（#294・#568） | 守る（測る） | `RT-294.64`・`RT-568.3`・`RT-568.2` | THR-ASVS-3.5.1・THR-ASVS-7.5.1 |
| GHSA-px42-mr8m-cpgh | `keycloak-core` | medium | `login-status-iframe` の `origin` でスクリプトを挿す | `check_session_iframe` を持たない | 当たらない | — | — |
| GHSA-5r7w-pjx8-99qg | `keycloak-services` | medium | 戻り先を確かめず、オープン リダイレクタ | 3qh2 と同じ | 守る（測る） | `TC-1.3`・`RT-486.1`・`RT-597.3` | THR-RFC9700-4.1-1・THR-CVE-OIDC-2 |
| GHSA-cf8f-w2c5-p5jr | `keycloak-core` | critical | サービス アカウントに推測できるメアドが付き、リセットで入れる | サービス アカウントの利用者を作らない（#544） | 当たらない | — | — |
| GHSA-9695-w6h2-jpv9 | `keycloak-core` | medium | ほかの利用者の資格情報の ID を送り MFA を消す | 削除は利用者名を WHERE に入れる。測るテストは無い | 守る（測らない） | — | THR-ASVS-7.5.1 |
| GHSA-8xj2-47xw-q78c | `keycloak-core` | medium | サインアウトした前の利用者の情報が次の利用者に見える | サーバの側は、要求ごとに今の Cookie の利用者を引き、サインアウトでセッションを終える（#559・#579）。画面のコントローラが継ぐ Open棟梁 の基底（`MyBaseMVController`・`MyBaseMVControllerCore`）が、設定 `FxCacheControl` が `on`（両版の雛形の既定）のとき `Cache-Control: no-store` を付けるので、ブラウザは画面を保管しない（`RT-597.7` は `/Manage/Index`・`/Manage/ChangePassword` を測る） | 守る（測る） | `RT-597.7` | THR-CVE-KC-2 |
| GHSA-qgmm-f2qw-r95f | `keycloak-core` | medium | 例外のログにパスワードが漏れる | 例外のログは文言とスタックだけ。引数は IsDebug のときだけ | 守る（測らない） | — | — |
| GHSA-jh7q-5mwf-qvhw | `keycloak-core` | medium | `request_uri` で SSRF | 登録した `request_uris` だけ、行き先も確かめる（#374・#376） | 守る（測る） | `RT-374.1`・`RT-374.2`・`RT-362.1` | THR-HIST-C68-1 |
| GHSA-pcv5-m2wh-66j3 | `keycloak-core` | medium | 登録の口で、公開クライアントの情報を認証なしに読める | `registration_access_token` だけで読める（RFC 7592 §2.1） | 守る（測る） | `RT-307.12`・`RT-307.9` | THR-ASVS-10.4.7 |
| GHSA-rpj2-w6fr-79hc | `keycloak-core` | medium | 直接のグラントの X509 の利用者認証が、期限切れの証明書を受ける | 証明書で利用者を認証する口が無い（ROPC はパスワード）。クライアントの mTLS は、アプリは Subject を照らすだけで、期限と連鎖は TLS の層（Kestrel・IIS）が確かめる | 当たらない | — | — |
| GHSA-fqc7-5xxc-ph7r | `keycloak-core` | medium | 管理コンソールのグループ名の格納型 XSS | 管理コンソール。MPAS にグループは無い | 当たらない | — | — |
| GHSA-3w4v-rvc4-2xpw | `keycloak-core` | medium | テーマの資源の相対パスで、任意のファイルを読ませる | テーマ（テンプレートの差し替え）が無い | 当たらない | — | — |
| GHSA-qpq9-jpv4-6gwr | `keycloak-core` | high | パスワードなしのサインインの流れで、誰でも任意の利用者にパスキーを登録できる | 登録の口は、サインイン済みの管理画面だけ（net10.0 の `/Manage/AddWebAuthnData`）。サインイン中の利用者と違う利用者名は断り、今のパスワードも確かめる。net48 版に登録の画面は無い（#137）。サインインの流れでは登録しない | 守る（測る） | `RT-294.69`・`RT-561.2` | THR-ASVS-7.5.1 |
| GHSA-j9xq-j329-2xvg | `keycloak-core` | medium | GHSA-4vc8-pg5c-vg4x の重複 | GHSA-4vc8-pg5c-vg4x と同じ | 守る（測る） | `RT-257.2` | — |
| GHSA-w8v7-c7pm-7wfr | `keycloak-core` | medium | 管理コンソールの既定のロールの XSS（重複） | 管理コンソール | 当たらない | — | — |
| GHSA-755v-r4x4-qf7m | `keycloak-core` | medium | 管理コンソールのグループの一覧の格納型 XSS | 管理コンソール | 当たらない | — | — |
| GHSA-v436-q368-hvgg | `keycloak-core` | medium | 動的登録の口が、失効させたアクセス トークンを受ける | 動的登録の口（`/register` と管理の口）は `CmnAccessToken.VerifyAccessToken` で確かめ、そこで jti と認可の ID の失効を見る | 守る（測る） | `RT-597.6` | THR-CVE-KC-1 |
| GHSA-vhvq-jh34-3fc8 | `keycloak-core` | medium | GHSA-c7xw-p58w-h6fj の重複 | GHSA-c7xw-p58w-h6fj と同じ | 守る（測る） | `RT-277.6`・`RT-294.61` | — |
| GHSA-w354-2f3c-qvg9 | `keycloak-services` | medium | 利用者の代理（impersonation）のエラーの文面に、利用者名を符号化せずに出す（XSS） | 利用者の代理の機能が無い。画面の値は Razor が符号化する | 当たらない | — | — |
| GHSA-m4fv-gm5m-4725 | `keycloak-services` | medium | 管理の REST API の `execute-actions-email` で、偽のリンクのメールを送らせる | 管理の REST API が無い | 当たらない | — | — |
| GHSA-9g98-5mj6-f9mv | `keycloak-services` | high | 要求から取れる値（UUID の code）で別の利用者になり替わる | 認可コードは乱数の値の全体を 1 つの鍵として引き、出したクライアントと照らし、1 回だけ使える | 守る（測る） | `RT-245.2`・`RT-421.1` | THR-RFC9700-4.5-1 |
| GHSA-c892-cwq6-qrqf | `keycloak-core` | medium | GHSA-5cc8-pgp5-7mpm の重複 | GHSA-5cc8-pgp5-7mpm と同じ | 当たらない | — | — |
| GHSA-f5h4-wmp5-xhg6 | `keycloak-server-spi-private`・`keycloak-services` | low | `device_code` を、別のクライアントのトークンに引き換えさせる | `device_code` を出したクライアントと、トークン要求のクライアントを照らす（#387） | 守る（測る） | `RT-387.2` | THR-HIST-C42-1 |
| GHSA-5cc8-pgp5-7mpm | `keycloak-core` | medium | 証明書の確かめ直しで、信頼のストアが無いと、どの証明書も受ける | アプリに、信頼のストアで確かめ直す処理が無い（Subject を照らすだけ。連鎖は TLS の層） | 当たらない | — | — |
| GHSA-3p62-6fjh-3p5h | `keycloak-services` | critical | SAML の ACS URL・OIDC の戻り先の `javascript:` で XSS | OIDC の form_post は、http・https のときだけ自動送信の form を出す（#433）。SAML2 の IdP の役の POST Binding も、返す先の ACS URL が http・https の絶対 URI でなければ応答を返さず、管理画面でも登録させない（**#625 で直した**。それまでは、登録した ACS URL のスキームを見ずに form の action に出していた） | 守る（測る） | `RT-433`（OIDC の側）・`RT-625.1`・`RT-625.2` | THR-CVE-KC-6 |
| GHSA-3qh5-qqj2-c78f | `keycloak-services` | high | mTLS のクライアント証明書の連鎖を確かめず、ほかのクライアントを装う | 登録の `tls_client_auth_subject_dn` と証明書の Subject を、クライアントごとに照らす。連鎖と失効は TLS の層が確かめる（配備で決まる） | 守る（測る） | `FA-6.2`・`RT-461.1` | THR-ASVS-10.4.10 |
| GHSA-c7xw-p58w-h6fj | `keycloak-core` | medium | メアドを変えても確認済みの印が残り、ほかの利用者を装う・締め出す | メアドは、新しいメアドに送った確認のリンクを踏んだときだけ変わる。メアドは一意 | 守る（測る） | `RT-277.6`・`RT-294.61` | — |
| GHSA-5q66-v53q-pm35 | `keycloak-core` | high | 自分で登録するとき、パスワードが利用者の属性に平文で残る | 登録はパスワードを利用者の管理の部品に渡してハッシュにするだけ。属性（非構造化データ）に入るのは決まった 2 項目だけ | 守る（測らない） | — | — |
| GHSA-8hc5-rmgf-qx6p | `keycloak-ldap-federation`・`keycloak-services` | low | LDAP の問い合わせへの挿し込みで、居る利用者名を知る | LDAP（利用者の連携）が無い | 当たらない | — | — |
| GHSA-5968-qw33-h47j | `keycloak-services` | medium | GHSA-cvg2-7c3j-g36j の重複 | GHSA-cvg2-7c3j-g36j と同じ | 守る（測る） | `RT-486.1`・`RT-433` | THR-RFC9700-4.1-1 |
| GHSA-cvg2-7c3j-g36j | `keycloak-services` | medium | ワイルドカードを付けた `redirect_uri` で、禁じたスキームを通す（反射型 XSS） | ワイルドカードは無く、登録の値と序数で完全一致させる（例外はループバックの IP のポートだけ）。form_post は http・https に限る | 守る（測る） | `RT-486.1`・`RT-433` | THR-RFC9700-4.1-1 |
| GHSA-mpwq-j3xf-7m5w | `keycloak-services` | high | URL を復号してから照らすので、ブラウザと違うホストに読む | 復号も正規化もせず、受けたままの文字列を登録の値と完全一致させる | 守る（測る） | `RT-486.1`・`RT-245.4` | THR-RFC9700-4.1-1 |
| GHSA-9vm7-v8wj-3fqw | `keycloak-core` | medium | `form_post.jwt`（JARM）で、form_post の修正を越える | スキームの確かめは JARM の分岐より前にあり、`form_post.jwt` にも効く | 守る（測る） | `RT-433` | THR-RFC9700-4.1-1 |
| GHSA-3hrr-xwvg-hxvr | `keycloak-core` | low | GHSA-cq42-vhv7-xr7p の重複 | GHSA-cq42-vhv7-xr7p と同じ | 守る（測る） | `RT-569.2`・`RT-257.2` | THR-MPAS-BF-4 |
| GHSA-mrv8-pqfj-7gp5 | `keycloak-services` | high | `redirect_uri` の照合のパスの辿り（`..`）で、許したホストを越える | ワイルドカードも接頭辞の照合も無く、完全一致 | 守る（測る） | `RT-486.1` | THR-RFC9700-4.1-1 |
| GHSA-4f53-xh3v-g8x4 | `keycloak-services` | medium | パスワードだけで認証した攻撃者が、2 つ目の要素を登録し、段階を上げた認証に使う | 2FA を有効にした利用者は、パスワードだけではサインインが済まない（2FA の途中は認証 Cookie が無い）。要素を足す画面は、サインイン済みの管理画面だけ | 守る（測らない） | — | THR-ASVS-7.5.1 |
| GHSA-8rmm-gm28-pj8q | `keycloak-services` | medium | SAML の POST Binding の ACS URL に `javascript:` を許し、form の送信で XSS | SAML2 の IdP の役は、返す先の ACS URL（`redirect_uri_saml`）が http・https の絶対 URI でなければ応答を返さない（`CmnEndpoints.CreateSamlResponse`）。登録の画面も http・https と `test_self_saml` に絞る（`AcsUrlList`）。動的登録では設定できない。**#625 で直した**（それまでは、スキームを見ずに POST の form の action に出し、登録の画面も絞らなかった） | 守る（測る） | `RT-625.1`・`RT-625.2` | THR-CVE-KC-6 |
| GHSA-46c8-635v-68r2 | `keycloak-services` | medium | 動的登録の「信頼するドメイン」の正規表現が緩い | ホストで動的登録を許す方針が無い。可否はトークンの scope と `software_statement` の発行者で決める | 当たらない | — | — |
| GHSA-j628-q885-8gr5 | `keycloak-services` | medium | WebAuthn のブラウザの側のエラーを、符号化せずにログに書く（ログの注入） | WebAuthn の失敗は、`LogSanitizer.Sanitize`（改行を潰し、長さを切る）を通して書く | 守る（測らない） | — | — |
| GHSA-m6q9-p373-g5q8 | `keycloak-services` | high | `checkLoginIframe` が、送り元を確かめずに別オリジンのメッセージを受ける | Session Management（`check_session_iframe`）を持たない | 当たらない | — | — |
| GHSA-72vp-xfrc-42xm | `keycloak-services` | high | ワイルドカードの `redirect_uri` の照合のパスの辿り | GHSA-mrv8-pqfj-7gp5 と同じ | 守る（測る） | `RT-486.1` | THR-RFC9700-4.1-1 |
| GHSA-c9h6-v78w-52wj | `keycloak-services` | medium | `prompt=login` の再認証で、別の利用者の新しいセッションが前と同じ sid を持つ | サインインのたびに、OP のセッションの識別子（sid の元）を作り直す | 守る（測る） | `RT-310.3` | THR-ASVS-7.2.4 |
| GHSA-7fpj-9hr8-28vh | `keycloak-services` | low | トークンの種類を確かめず、logout_token をアクセス トークンに引き換える | Token Exchange が無い。資源の側は `typ`=`at+jwt` だけを受ける | 守る（測る） | `RT-486.6` | THR-RFC8725-2.8-2 |
| GHSA-4vrx-8phj-x3mg | `keycloak-services` | high | GHSA-69fp-7c8p-crjr の重複 | GHSA-69fp-7c8p-crjr と同じ | 守る（測らない） | — | — |
| GHSA-69fp-7c8p-crjr | `keycloak-services` | high | PAR のクライアントが送った値を、Cookie に平文で入れる | 未サインインの `request_uri` の要求は、戻り先の URL でサインインの画面へ送るだけで、要求の値を Cookie に書かない。要求を Cookie に預ける口（SAML の POST の要求・ID 連携の状態）は暗号化する | 守る（測らない） | — | — |
| GHSA-2cww-fgmg-4jqc | `keycloak-services` | high | 権限の低い利用者が、管理の機能を使える | 管理の REST API・細かい管理の権限が無い | 当たらない | — | — |
| GHSA-4vc8-pg5c-vg4x | `keycloak-services` | low | メアドを利用者名にでき、既存のメアドと重ねて、本人がサインイン・リセットできなくなる | 利用者名に `@` を禁じる（登録・管理者の作成）。サインインは `@` を含めばメアドで引き、メアドは一意 | 守る（測る） | `RT-257.2` | — |
| GHSA-cq42-vhv7-xr7p | `keycloak-services` | low | メアドの形の利用者名を使い、ほかの利用者をロックアウトさせる | 利用者名に `@` を禁じる。ロックアウトの間もパスキーは通す。送信元ごとの上限もある | 守る（測る） | `RT-569.2`・`RT-257.2` | THR-MPAS-BF-4 |
| GHSA-gmrm-8fx4-66x7 | `keycloak-core` | low | LDAP の試しの口で、接続の資格情報を漏らす（重複） | LDAP・管理コンソールが無い | 当たらない | — | — |
| GHSA-8wm9-24qg-m5qj | `keycloak-services` | medium | GHSA-gc7q-jgjv-vjr2 の重複 | GHSA-gc7q-jgjv-vjr2 と同じ | 守る（測る） | `RT-316.1`・`RT-316.2` | THR-MPAS-BF-1 |
| GHSA-j76j-rqwj-jmvv | `keycloak-services` | high | GHSA-5rxp-2rhr-qwqv の重複 | GHSA-5rxp-2rhr-qwqv と同じ | 当たらない | — | — |
| GHSA-g4gc-rh26-m3p5 | `keycloak-core` | medium | `referrer`・`referrer_uri` のパラメタでのオープン リダイレクト | その 2 つのパラメタを受ける口が無い | 当たらない | — | — |
| GHSA-57rh-gr4v-j5f6 | `keycloak-core` | medium | GHSA-xmmm-jw76-q7vg の重複 | GHSA-xmmm-jw76-q7vg と同じ | 当たる（受け入れた） | `RT-585.1`・`RT-569.7` | THR-ASVS-6.5.5 |
| GHSA-w97f-w3hq-36g2 | `keycloak-core` | high | 1 つの物に持てる属性の数に上限が無く、資源を使い切らせる | 利用者が任意の属性を足す口が無い（列は決まっていて、非構造化データは 2 項目 × 512 文字） | 当たらない | — | — |
| GHSA-gc7q-jgjv-vjr2 | `keycloak-services` | medium | 同時のサインインの試みが、ロックアウトの確かめを通り、上限より多く当てられる | 失敗の数えは、DB では読んだ値が合うときだけ書き（ConcurrencyStamp）、競合すれば読み直して当て直す（#316）。両版で、上限 20 の利用者に間違ったパスワードを同時に 80 回送ると、照合して断ったのは 19 回で、残りはロックアウトの画面だった（2026-12-29 に一時的なテストで確かめた） | 守る（測る） | `RT-316.1`・`RT-316.2` | THR-MPAS-BF-1 |
| GHSA-vvf8-2h68-9475 | `keycloak-services` | high | GHSA-w8gr-xwp4-r9f7 の重複 | 同じ | 守る（測る） | `RT-545.1` | THR-RFC9700-4.1-3 |
| GHSA-w8gr-xwp4-r9f7 | `keycloak-services` | medium | ループバックの `redirect_uri` の例外の照合が緩く、ほかの宛先へ送る | 例外はループバックの IP の http だけで、ポートを除いた完全一致。`localhost` は例外にしない。`127.0.0.1.evil`・`127.0.0.1@evil` は当てない（#545） | 守る（測る） | `RT-545.1` | THR-RFC9700-4.1-3 |
| GHSA-5rxp-2rhr-qwqv | `keycloak-services` | high | Elytron の SAML アダプタのセッションの固定 | アダプタを持たない | 当たらない | — | — |
| GHSA-xmmm-jw76-q7vg | `keycloak-core` | medium | TOTP のコードが刻みより長く通る | 認証アプリのコードは前後 1 刻み（最長およそ 90 秒）で受ける（RFC 6238 §5.2 の遅れと時計のずれのため。#585 の人の判断）。使ったコードは記録して 2 回目を断る（`TwoFactorCodeLedger`）。net48 版には認証アプリの 2FA が無い | 当たる（受け入れた） | `RT-585.1`・`RT-569.7` | THR-ASVS-6.5.5 |
| GHSA-j3x3-r585-4qhg | `keycloak-services` | medium | GHSA-wq8x-cg39-8mrr の重複 | 同じ | 当たらない | — | — |
| GHSA-wq8x-cg39-8mrr | `keycloak-services` | high | 管理の検索の口の ReDoS | 管理の REST API。MPAS の正規表現は固定の E.164 の 1 つだけ | 当たらない | — | — |
| GHSA-93ww-43rr-79v3 | `keycloak-core` | high | TLS を終える逆プロキシの後ろで、ヘッダのクライアント証明書を信じる | 証明書は TLS の接続からだけ取る。ヘッダから読む口が無い | 当たらない | — | THR-RFC9700-4.13-1 |
| GHSA-rq4w-cjrr-h8w8 | `keycloak-services` | medium | GHSA-gvgg-2r3r-53x7 の重複 | 同じ | 当たらない | — | — |
| GHSA-q4xq-445g-g6ch | `keycloak-core` | low | 管理コンソールの認可サービスの XSS | 管理コンソール・認可サービス | 当たらない | — | — |
| GHSA-gvgg-2r3r-53x7 | `keycloak-services` | medium | 組織のマッパがメアドの形だけで組織に属するとトークンに書く | Organizations | 当たらない | — | — |
| GHSA-2935-2wfm-hhpv | `keycloak-services` | medium | JWT のクライアント認証の使い切りの記録を `exp` まで持ち、記録が増え続ける | `client_assertion` と JWT Bearer の `assertion` の使い切りの記録は `exp` の 60 秒後まで持つ。**寿命（`exp` − 今）を 60 分（時計のずれ 10 秒を足す）までにした**（**#626 で直した**。それまでは上限が無く、両版で 10 年後の `exp` の `client_assertion` を受けた。2026-12-29 に確かめた）。`client_assertion` は `invalid_client`、JWT Bearer は `jti` の有無によらず `invalid_grant` で断り、記録を書く前に確かめる。上限は CIBA の要求・FAPI の Request Object と同じ 60 分（定数） | 守る（測る） | `RT-626.1`・`RT-626.2`・単体 `AssertionLifetimeTests` | THR-CVE-KC-7 |
| GHSA-fx44-2wx5-5fvp | `keycloak-services` | medium | GHSA-5jfq-x6xp-7rw2 の重複 | 同じ | 守る（測らない） | — | THR-ASVS-6.3.4 |
| GHSA-r934-w73g-v4p8 | `keycloak-services` | high | GHSA-hw58-3793-42gg の重複 | 同じ | 守る（測らない） | — | THR-OIDC-16.17-1 |
| GHSA-hw58-3793-42gg | `keycloak-services` | high | 外へ出す TLS の確かめが設定で飛ぶ | 確かめを外す設定が無く、.NET の既定で確かめる | 守る（測らない） | — | THR-OIDC-16.17-1 |
| GHSA-5jfq-x6xp-7rw2 | `keycloak-services` | medium | 求めた操作（2FA の設定）を済ませていない利用者に、別の口がトークンを出す | 2FA を求める利用者は、画面のすべての口で 2FA の設定へ送る（`TwoFactorEnrollmentFilter`）。ROPC は断る。`RT-569.4`・`.5` は特別な構成で TESTCASES.md に無い | 守る（測らない） | — | THR-ASVS-6.3.4 |
| GHSA-gj52-35xm-gxjh | `keycloak-services` | medium | GHSA-xhpr-465j-7p9q の重複 | 同じ | 当たらない | — | — |
| GHSA-83j7-mhw9-388w | `keycloak-services` | medium | GHSA-27gp-8389-hm4w の重複 | 同じ | 当たらない | — | — |
| GHSA-xhpr-465j-7p9q | `keycloak-services` | medium | ID 連携の最初のサインインで、利用者がメアドを書き換え、確認のメールで結び付けさせる | メアドを直す画面も結び付けの確認のメールも無い。結び付けは上流が検証済みと言ったときだけ（#140）。2FA の利用者は結び付けない（#562） | 当たらない | — | THR-ASVS-6.8.1 |
| GHSA-27gp-8389-hm4w | `keycloak-services` | medium | FGAP v2 で manage-users の管理者が自分に realm-admin を付ける | FGAP | 当たらない | — | — |
| GHSA-qj5r-2r5p-phc7 | `keycloak-services` | medium | GHSA-m4j5-5x4r-2xp9 の重複 | 同じ | 守る（測らない） | — | — |
| GHSA-m4j5-5x4r-2xp9 | `keycloak-services` | medium | メアドの特殊な文字で SMTP のコマンドを挿し込む | 画面のメアドは `[EmailAddress]` で確かめ、送信は `System.Net.Mail` の `MailMessage`（宛先を `MailAddress` として読む）で、SMTP のコマンドを自分で組み立てない。CR・LF を含むメアドは、`EmailAddressAttribute` も `MailAddress` も断る（2026-12-29 に PowerShell 7 で確かめた）。E2E は SMTP を使わないので測れない | 守る（測らない） | — | — |
| GHSA-895x-rfqp-jh5c | `keycloak-services` | medium | クライアントの scope を外しても、出した refresh_token が前の範囲で使える | MPAS に `offline_access` は無い。更新は、預けた scope を今の登録の scope で絞ってからアクセス トークンを作り、重ならなければ `invalid_grant` で断る。照会も同じく絞り、重ならなければ `active=false`（**#627 で直した**。それまでは、預けた payload の scope のまま作っていた。入れ替えた refresh_token には元の範囲を預ける。RFC 6749 §6） | 守る（測る） | `RT-627.1`〜`RT-627.3` | THR-CVE-KC-8 |
| GHSA-64w3-5q9m-68xf | `keycloak-services` | medium | Remember Me を切っても既存のセッションは長いまま | サーバの側の寿命を変える Remember Me の設定は無い。絶対の上限は要求のたびに今の設定で数える | 守る（測らない） | — | THR-ASVS-7.1.1 |
| GHSA-rg35-5v25-mqvp | `keycloak-services` | medium | 同じブラウザで、ほかの利用者が前の利用者のセッションを引き継ぐ | 記録はチケットの利用者と同じときだけ使い続け、違えば新しい識別子で作り前の記録を消す | 守る（測らない） | — | THR-ASVS-7.2.4 |
| GHSA-6q37-7866-h27j | `keycloak-services` | low | 管理の REST API のロールの口 | 管理の REST API | 当たらない | — | — |
| GHSA-m2w5-7xhv-w6fh | `keycloak-services` | low | 入れ替える refresh_token の確かめと更新が原子的でない | 使用済みの印は 1 回の書き込みで決める（`MarkAsUsed`。#332） | 守る（測る） | `RT-332.2` | THR-RFC9700-4.14-1 |
| GHSA-wv3h-x6c4-r867 | `keycloak-services` | medium | Token Exchange で、無効にした利用者にトークンを出す | Token Exchange が無い（更新は消された利用者を断る） | 当たらない | — | — |
| GHSA-594w-2fwp-jwrc | `keycloak-services` | low | 管理の REST API がスキーマを出す | 管理の REST API | 当たらない | — | — |
| GHSA-63v5-26vq-m4vm | `keycloak-services` | low | SAML の SP で `SubjectConfirmationData` の `NotOnOrAfter` を確かめない | 部品が 2 か所の `NotOnOrAfter` の早い方で確かめる | 守る（測る） | `RT-485.2` | THR-ASVS-6.8.3 |
| GHSA-g78x-7vwx-9f58 | `keycloak-services` | low | 管理 API で隠した属性を読む | 管理の REST API | 当たらない | — | — |
| GHSA-fm6w-rrp3-2x4w | `keycloak-services` | medium | UMA のポリシーの更新 | UMA | 当たらない | — | — |
| GHSA-37gf-gmxv-74wv | `keycloak-services` | high | JWT の認可グラントで、無効にした IdP の鍵の assertion を受ける | JWT Bearer の発行者はクライアント自身（#553）。外部の IdP の一覧を持たない。`software_statement` の発行者は `Enabled` を見る | 当たらない | — | — |
| GHSA-hcvw-475w-8g7p | `keycloak-services` | high | 組織の招待のトークンの署名を確かめない | Organizations | 当たらない | — | — |
| GHSA-fjf4-6f34-w64q | `keycloak-services` | low | Docker の登録の口 | Docker の口が無い | 当たらない | — | — |
| GHSA-7g5x-9c4v-4w5r | `keycloak-services` | low | WebAuthn の登録で、direct の attestation の設定なのに `fmt: none` を受ける | attestation を求める方針が無い | 当たらない | — | — |
| GHSA-m297-3jv9-m927 | `keycloak-services` | high | 無効にした IdP でも、前に作ったサインインの要求で ID 連携できる | 戻りの口は上流を引き直し、`IsUsable`（Enabled）でない上流はエラー画面 | 守る（測らない） | — | — |
| GHSA-xh32-c9wx-phrp | `keycloak-services` | low | 管理の口で隠した属性を読む | 管理の REST API | 当たらない | — | — |
| GHSA-8g9r-9wjw-37j4 | `keycloak-services` | medium | 弱い認証のセッションで 2FA を消し、自分の 2FA を付ける | 2FA の利用者は、どの経路でも 2FA を通らないとセッションにならない。2FA の変更はパスワードも求める | 守る（測る） | `RT-294.64`・`RT-568.2`・`RT-568.3`・`RT-562.2`・`RT-569.3` | THR-ASVS-7.5.1 |
| GHSA-x4p7-7chp-64hq | `keycloak-server-spi-private`・`keycloak-services` | high | IdP から始まる SAML のサインインで、無効にした IdP の応答を受ける | IdP から始まる応答を受けない（#449）。上流は `IsUsable` で引き直す | 守る（測る） | `RT-449.3` | THR-RFC9700-4.7-2 |
| GHSA-4pgc-gfrr-wcmg | `keycloak-services` | medium | UMA の resource_set | UMA | 当たらない | — | — |
| GHSA-rhgq-f8x5-j2jc | `keycloak-services` | low | Organizations の identity-first で利用者が居るかが分かる | Organizations。MPAS 自身の列挙は THR-MPAS-ENUM-2（`RT-570.1`） | 当たらない | — | — |
| GHSA-22rm-wp4x-v5cx | `keycloak-services` | low | 更新の要求の値が back-channel logout の URL に入り SSRF | `backchannel_logout_uri` は登録の値だけで、要求の値は入らない。行き先も確かめる（#426） | 守る（測る） | `RT-426.3` | THR-HIST-C68-1 |
| GHSA-q35r-vvhv-vx5h | `keycloak-model-jpa`・`keycloak-server-spi-private`・`keycloak-services` | medium | UMA の permission ticket の口 | UMA | 当たらない | — | — |
| GHSA-7xf9-4jfc-wgm4 | `keycloak-services` | medium | manage-clients の権限で realm の管理者になる | FGAP | 当たらない | — | — |
| GHSA-cjm2-j6cm-6p6m | `keycloak-services` | high | ワイルドカードの `redirect_uri` の許すパスを、`..;/` の辿りで抜ける | `redirect_uri` は登録と単純文字列比較で完全一致させる（ワイルドカード・前方一致は無い。#263・#306）。例外はループバックの IP のポートだけで、パスは完全一致のまま（#545） | 守る（測る） | `RT-306.2`・`RT-545.1` | THR-RFC9700-4.1-1 |
| GHSA-h4wv-g838-66g3 | `keycloak-services` | high | トークン エンドポイントに長い `scope` を送り、処理に時間をかけさせる（DoS） | scope の絞り込みは、扱う scope との照合だけで、要求の長さに比例する（二乗にならない）。`/token` には口ごとのレート制限があり、本文の大きさはサーバの既定の上限で抑える | 守る（測らない） | — | — |
| GHSA-hj93-h7pg-fh6v | `keycloak-services` | high | 共有の使い切りの入れ物に、名前の空間と型の分け隔てが無く、認可コードを偽造できる | 認可コードは専用の表（`AuthenticationCodeDictionary`）に置き、キーはサーバが乱数で作る。使い切りの記録（`UsedOnce`）は名前の空間で分ける。どちらも、外から任意のキーで書き込む口は無い | 守る（測らない） | — | — |
| GHSA-rx66-hj7g-28h7 | `keycloak-services` | medium | 使い切りの入れ物の記録を消させ、使ったアクション トークン（パスワードのリセットのリンク）を使い回す | 使い切りの記録を消すのは期限切れの掃除だけで、外からキーを指定して消す口は無い。パスワードのリセットのリンクは利用者の管理の部品のトークンで、リセットすると SecurityStamp が変わるので、同じリンクはもう通らない | 守る（測る） | `RT-597.8` | THR-CVE-KC-3 |
| GHSA-f2hx-5fx3-hmcv | `keycloak-services` | high | UMA のポリシーの作成に、ほかの利用者の資源を混ぜる | UMA・認可サービスが無い | 当たらない | — | — |
| GHSA-5v8v-xvjv-57x7 | `keycloak-services` | low | UMA のトークン エンドポイントが、署名を確かめる前の JWT の `azp` を `Access-Control-Allow-Origin` に返す | UMA が無い。MPAS の CORS は、口ごとのポリシーで、許すオリジンを登録から導く（要求の値は使わない。#265・#266） | 当たらない | — | — |
| GHSA-m32f-8vh9-2hh3 | `keycloak-services` | medium | 組織の選択の画面で、組織の別名をインラインの `onclick` に入れる（蓄積型 XSS） | Organizations が無い | 当たらない | — | — |
| GHSA-hm32-hfmw-rhvg | `keycloak-services` | medium | 機能（Account の REST API）を閉じても、版付きのパスの一部の口が動く | Account の REST API が無い | 当たらない | — | — |
| GHSA-g8vr-x4qh-25qg | `keycloak-services` | medium | WebAuthn の登録で、サーバが資格情報の値（alg など）をポリシーと照らさない | 登録の options はサーバのセッションに置き、検証には部品（Fido2 4.2.0）の `MakeNewCredentialAsync` に元の options を渡す。部品は alg を options の `pubKeyCredParams` と、UV のフラグを `userVerification=required` と照らす（#561） | 守る（測らない） | — | — |
| GHSA-83c4-ffjp-mxp9 | `keycloak-services` | medium | 照会（introspection）が失効の方針を守らず、失効したトークンを active にする | 照会はアクセス トークンの検証（`VerifyAccessToken`）と同じ失効の確かめを通るので、失効したものは active=false | 守る（測る） | `RT-294.38`・`EX-2.1` | THR-OIDC-16.18-1 |
| GHSA-4x37-hw65-52w8 | `keycloak-services` | medium | 照会で、ほかの資源・クライアントに宛てたトークンのクレームを読む | ほかのクライアントに出したトークンには、active=false だけを返す（`CheckTokenOwner`。#194） | 守る（測る） | `EX-3.3` | THR-HIST-C2-1 |
| GHSA-rrv7-3mqf-hxfr | `keycloak-services` | medium | 管理の API（evaluate-scopes）に任意の利用者の ID を渡し、個人情報を読む | 管理の REST API が無い | 当たらない | — | — |
| GHSA-933f-rg6j-f46p | `keycloak-services` | medium | Account の Resources の利用者の検索で、ほかの利用者の情報を読む | UMA・Account の Resources が無い | 当たらない | — | — |
| GHSA-w4p5-rfh6-cwrv | `keycloak-services` | medium | execute-actions のメールのリンクを使い回し、他人の利用者に認証器を登録する | メールのリンクで認証器を登録させる口が無い。パスキーの登録は、サインインした利用者の管理の画面だけ | 当たらない | — | — |
| GHSA-c739-f6xw-6pv2 | `keycloak-services` | medium | Protection API の IDOR で、ほかの資源サーバの資源を読み書きする | Protection API が無い | 当たらない | — | — |
| GHSA-hf67-5vvq-fm3r | `keycloak-services` | high | `/login-actions/restart` が URL のハンドルで認証の途中の状態を作り直し、セッションを固定する | URL のハンドルで引く、サーバの側の認証の途中の状態が無い。途中の状態は、保護した Cookie（`__Host-`。#566）でブラウザに結び付ける | 当たらない | — | — |
| GHSA-rp95-xpg9-c2cq | `keycloak-services` | high | ワイルドカードの `redirect_uri` で、利用者情報（`@`）の読み違いから外のサイトへ送る | ワイルドカードが無く、完全一致。ループバックの例外は `http://127.0.0.1@evil/` に当てない（#545） | 守る（測る） | `RT-306.2`・`RT-545.1` | THR-RFC9700-4.1-1 |
| GHSA-hq3p-w4xv-x7vp | `keycloak-services` | high | クライアントで禁じた Implicit を、クライアントの値を偽って通す | Implicit は、設定・登録の `response_types`・`grant_types`・登録種別（`ClientModePolicy`）で、同意の前に断る。発行のときにも見る（#294・#224） | 守る（測る） | `RT-294.55`・`21-1.1`・`RT-346.9` | THR-ASVS-10.4.4 |
| GHSA-m6qj-3mpp-57v8 | `keycloak-services` | medium | 別のセッションの確かめの証明が上流の ID に結び付いておらず、上流の別の利用者が使えて結び付く | 別のセッションの確かめの証明が無い。結び付けは、いま処理している上流の応答の (iss, sub) で、その場で行う（#140・#151）。2FA の利用者には自動で結び付けない（#562） | 当たらない | — | — |
| GHSA-wcvj-vpvw-9rr5 | `keycloak-services` | medium | 広い `redirect_uri` の登録と、同じパラメタの重ね | 広い登録（ワイルドカード）が無く、完全一致。GET・POST の認可要求、同意の送信と PAR は、同じパラメタの 2 回を `invalid_request` で断る（**GET の認可要求と同意の送信は #630 で直した**。それまでは GET は重ねを断らず、登録した値が先なら 2 回目を捨てて code を返した。どちらの順でも、登録していない値へは送らなかった。2026-12-29 に E2E で確かめた） | 守る（測る） | `RT-597.9`・`RT-630.1`・`RT-630.2`・`RT-359.3`・`RT-359.7`・`RT-359.11`・`RT-294.79` | THR-CVE-KC-4 |
| GHSA-rr5q-3xwr-f323 | `keycloak-server-spi-private`・`keycloak-services` | medium | Token Exchange の長すぎる `subject_token` を黙って捨てる | Token Exchange が無い（コードを grep して確かめた） | 当たらない | — | — |
| GHSA-q6h7-xxp7-7429 | `keycloak-services` | medium | ロックアウトされた利用者に、CIBA でトークンを出す | MPAS のロックアウトは、パスワードの総当たりだけを止め、ほかの要素は通す（#569 の決め。パスキーもロックアウトの間に通す）。CIBA の承認は認証デバイスで行い、パスワードを使わない。人の判断で、方針どおり当たらないとした | 当たらない | — | THR-MPAS-BF-4 |
| GHSA-p3v8-fm5p-v84h | `keycloak-services` | medium | JWE の Request Object の中身が署名なしでも受ける | JWE の Request Object を受けない。`none` と署名の無いものは断る | 守る（測る） | `RT-370.3`・`RT-374.2` | THR-RFC8725-2.3-1 |
| GHSA-fqjh-8322-vgrv | `keycloak-services` | medium | SAML ECP（SOAP）の faultstring の違いから、クライアントのプロトコルを知る | ECP・SOAP の口が無い | 当たらない | — | — |
| GHSA-8hcx-p7m8-gc28 | `keycloak-services` | high | GHSA-32h4-44jj-c5vx の重複 | 同じ | 当たらない | — | — |
| GHSA-33j3-g875-37rp | `keycloak-services` | medium | クライアントの方針で禁じた ROPC が、条件の組み合わせで素通りする | ROPC は、設定と `ClientModePolicy`（normal だけ）の両方で決まる | 守る（測る） | `21-1.1` | THR-ASVS-10.4.4 |
| GHSA-4q93-v92x-p89f | `keycloak-server-spi-private`・`keycloak-services` | medium | Organizations を閉じても、トークンに組織の情報が出る | Organizations が無い | 当たらない | — | — |
| GHSA-cpf7-j4cf-vqx4 | `keycloak-services` | medium | 動的登録の口に崩れた `Authorization: Bearer` を送り 500 にする | ヘッダは部品の `AuthenticationHeader.GetAccessToken` で読み、読めなければ 401 | 守る（測る） | `RT-597.6`・`RT-488.8` | THR-CVE-KC-1 |
| GHSA-v5g5-wwmp-jppw | `keycloak-services` | medium | 再び起動すると、失効の仕組みが戻り、失効した refresh_token を使い回せる | refresh_token の使用済み（`UsedDate`）と失効の記録は、DB のストアでは表に書くので、起動し直しても残る。`mem` のストアはプロセスのメモリに持つので、起動し直すと失効の記録も refresh_token そのものも消える（`mem` は開発・試験用。失効させたアクセス トークンは、起動し直すと `exp` まで通るとみている。動かしていない）。起動し直しを測るテストは無い | 守る（測らない） | — | THR-RFC9700-4.14-1 |
| GHSA-6g26-7cx5-mrrg | `keycloak-services` | low | 委任した管理者が、隠すはずの利用者の属性を読む | FGAP・管理の REST API が無い | 当たらない | — | — |
| GHSA-q929-g23j-2rc7 | `keycloak-services` | medium | GHSA-r7rc-c989-86g6 の重複 | 同じ | 守る（測る） | `RT-346.1`・`RT-307.11` | — |
| GHSA-gfv4-4vr2-rr4g | `keycloak-services` | medium | GHSA-w3p3-7cjg-vgfw の重複 | 同じ | 当たらない | — | — |
| GHSA-7pm9-g8jh-3m74 | `keycloak-services` | medium | GHSA-9jrw-8xf7-xqhq の重複 | 同じ | 当たらない | — | — |
| GHSA-79qw-g39g-mfxc | `keycloak-policy-enforcer`・`keycloak-services` | high | GHSA-f5p5-6xmx-p252 の重複 | 同じ | 当たらない | — | — |
| GHSA-37j9-56gh-j2r7 | `keycloak-services` | high | GHSA-v3f7-2p4r-mwfw の重複 | 同じ | 守る（測る） | `RT-433`・`RT-427.3`・`RT-426.3` | THR-ASVS-3.2.2 |
| GHSA-gqj5-2xp5-3qmp | `keycloak-services` | high | GHSA-j97h-3f8r-mrjr の重複 | 同じ | 守る（測る） | `RT-552.2`・`RT-410.2`・`EX-7.3`・`RT-553.1` | THR-RFC8725-2.1-2 |
| GHSA-32h4-44jj-c5vx | `keycloak-services` | high | FGAP の限られた管理者が、クライアントの scope の対応に任意のロールを入れる | FGAP が無い | 当たらない | — | — |
| GHSA-794g-x443-36f7 | `keycloak-services` | high | 署名の無い SAML の応答で、暗号化した Assertion を確かめずに受ける | `EncryptedAssertion` を受けない（コードを grep して確かめた） | 当たらない | — | — |
| GHSA-4gv3-mc9p-5wqc | `keycloak-services` | critical | パスワードのリセットで、メールのリンクを踏まずに新しいパスワードを決める | リセットは、メールで届いた `code` を `ResetPasswordAsync` で確かめたときだけ | 守る（測る） | `RT-294.33`・`RT-294.7`・`RT-294.27` | THR-HIST-C30-1 |
| GHSA-r7rc-c989-86g6 | `keycloak-services` | medium | 管理者が止めたクライアントを、登録のアクセス トークンで有効に戻す | 止める状態が無い（消す）。消すと RAT の行が無くなり 401。PUT では、管理画面で決めた登録種別と締める項目を下げられない（#346・#307） | 守る（測る） | `RT-346.1`・`RT-307.11` | — |
| GHSA-f5p5-6xmx-p252 | `keycloak-policy-enforcer`・`keycloak-services` | high | Policy Enforcer（アダプタ）が URL を方針の外と比べ違える | アダプタが無い。認可は属性（`[Authorize]`・ロール）で決める | 当たらない | — | — |
| GHSA-w3p3-7cjg-vgfw | `keycloak-services` | medium | UMA の permission ticket の接頭辞で、同じ型の資源にすべて入る | UMA が無い | 当たらない | — | — |
| GHSA-9jrw-8xf7-xqhq | `keycloak-services` | medium | 管理者が keystore に任意のパスを渡し、ファイルの在りかを探る | 管理の REST API が無い | 当たらない | — | — |
| GHSA-v3f7-2p4r-mwfw | `keycloak-services` | high | 大文字小文字を混ぜた `javascript:`・`data:` の `redirect_uri` で、URI の確かめを抜ける（XSS） | URI を画面に出す口では http・https だけを通す（#433・#426・#427・#459） | 守る（測る） | `RT-433`・`RT-427.3`・`RT-426.3` | THR-ASVS-3.2.2 |
| GHSA-j97h-3f8r-mrjr | `keycloak-services` | high | JWT Authorization Grant の alg の取り違えで、連携した利用者を装う | JWT Bearer のグラントは `sub`＝`client_id` だけを受け（#553）、1 つの鍵は 1 つの alg でだけ受ける（#552） | 守る（測る） | `RT-552.2`・`RT-410.2`・`EX-7.3`・`RT-553.1` | THR-RFC8725-2.1-2 |

**集計**：当たらない 84 件・守る 92 件（うち測らない 23 件）・当たる 0 件・当たる（受け入れた）4 件（#597 で当てた時点では、守る 85 件・当たる 7 件。#624・#625 で 2 件ずつ、#626・#627・#628 で 1 件ずつを直した）。

- **当てた時点で当たる 7 件は、公開の Issue で直す**：#624（リセットのリンクを要求の `Host` から作る。2 件。**直した**）・#625（SAML2 の POST Binding の ACS URL のスキーム。2 件。**直した**）・#626（`client_assertion` の `exp` の上限。**直した**）・#627（更新で今の登録の scope で絞り直さない。**直した**）・#628（`EnableSignupProcess=false` でも外部ログイン・ID 連携が利用者を作る。**外部ログインを直した**。ID 連携は #633）。直したら、その行を「守る」にし、threat.md の `THR-CVE-KC-5`〜`9` を「測る」にする
- **当たる（受け入れた）4 件**：利用者名の紛らわしい文字（GHSA-pf38-cw3p-22q9・GHSA-mwm4-5qwr-g9pf）と、認証アプリのコードの前後 1 刻み（GHSA-xmmm-jw76-q7vg・GHSA-57rh-gr4v-j5f6。#585 の決め）
- **方針として当たらないとしたもの**：ロックアウトの利用者の CIBA（GHSA-q6h7-xxp7-7429。#569 の決め）、SAML の鍵の証明書の期限（GHSA-xvv8-8wh9-9fh2。SAML V2.0 Metadata Interoperability Profile §2.6.1）
- **#597 で足したテストは `RT-597.5`〜`.9`**（`AdvisoryTypeTests`。両版）。パスワードの変更の今のパスワード、動的登録の口の失効したトークンと崩れた `Authorization`、利用者の画面の `no-store`、使ったリセットのリンク、GET の認可要求の `redirect_uri` の重ね。**`RT-597.9` は、測って #630（GET の認可要求で同じパラメタの重ねを断らない）を見つけた**ので、`code` を返さないことは #630 まで観測にした（登録していない値へ送らないことは検証。#630 で直し、検証に上げた）
- **守る（測らない）23 件**は、行ごとに理由を書いた。E2E で測れないもの（ログ・保存した行の中身・時刻の窓・起動し直し・配備の TLS）と、構成が要るもの（無効にした上流・特別な構成の 2FA の強制）が多い
- **本題の外で見つけたもの**：利用者名の変更（`/Manage/ChangeUserName`）が `@` を含む利用者名を受ける（#629。弱点ではない。GHSA-4vc8-pg5c-vg4x を当てたときに気付いた。**#629 で直した**。`RT-629.1`）
