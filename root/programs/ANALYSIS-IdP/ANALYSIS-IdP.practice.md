# ANALYSIS-IdP.practice.md — 品質確保のプラクティスの一覧（確かめ方の一覧）

対象: `root/programs` の IdP / STS 実装（認可サーバ・資源サーバの役と、ID 連携のクライアント・SP の役）と、その確かめ方（テスト・CI・文書） / 最終更新: 2027-01-02（#600 で ASVS 5.0.0 の V1・V2・V4・V12〜V16 と OWASP API Security Top 10 2023 の行を「当てた」にした。2026-12-21：#557 で作成し、出典の拾い漏れを別のモデルでレビューして 21 行を足し、一部・未の行を #597〜#611 に起票した）。2026-12-29（#602 で 10 節の 3 行を直した。#597 で 8 節の 6 行を当てた）。2027-01-01（#599 で PRC-ASVS-V8・V11 を当て、PRC-ASVS-LEVEL に人の判断を書いた）

**セキュリティ・認証・認可・ゲートのプロダクトの品質を確かめるプラクティスを、外の出典（規格・RFC・論文・ツールの文書）から 1 行ずつ起こし、それぞれを「当てた」か「当てないと決めた（理由つき）」かで閉じる。**
本書を**確かめ方の一覧（リリースの関門）**とし、全部の行が「当てた」「当てない」「人が決める」になった時点を、収束の判定の起点とする（#557）。

- **一覧の出どころを、AI の内側でなく外の出典に置く。** [`ANALYSIS-IdP.requirement.md`](ANALYSIS-IdP.requirement.md)（要求の一覧）と [`ANALYSIS-IdP.threat.md`](ANALYSIS-IdP.threat.md)（脅威の一覧）は、仕様の文面から行を起こす。本書は、どの出典をどの一覧で当てたかの一段上の表である
- **要件・脅威の 1 つずつは、本書に写さない。** 本書の 1 行は「出典 × 章」で、当否の細目は、当て方の列が指す一覧（`REQ-…`・`THR-…`）が持つ（#557 で決めた）
- **本書は公開ファイルである。** 未修正のセキュリティの弱点は書かない（[`../../../AGENTS.md`](../../../AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」）。当てて弱点が見つかったら、行を書く前に人に報告する
- 入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)。テストの役割分担は [`ANALYSIS-IdP.testcase.md`](ANALYSIS-IdP.testcase.md)

## 書き方

- **ID**：`PRC-<出典>-<章>`（例 `PRC-ASVS-V8`）。**ID は変えない**（起票の本文から引くため）。行を足すときは、出典の章で新しい ID を作る
- **出典**：一次情報（規格・RFC・論文・ツールの文書）と版・節。**二次情報だけの行は作らない。** 版と節は、作った日（2026-12-21）に原典で確かめた（各節の冒頭に URL）
- **当て方**：この製品のどこに、何で当てたか（一覧の ID・テストの ID・CI のワークフロー・文書）
- **状態**
  - **当てた**：出典の章の項目ごとに当否を付けた一覧があり、全項目に判定がある（判定が「不適合」の項目は、その一覧が Issue を持つ）。または、道具を CI で回している
  - **一部**：章の一部の項目だけを当てたか、個々の Issue で直しただけで、章の項目ごとの一覧が無い
  - **未**：当てていない
  - **当てない（理由）**：当てないと決めた。理由と、当てるなら要るものを括弧に書く。#486 の「測らない」と同じで、理由があれば不適合にはしない
  - **人が決める**：AI だけでは閉じない（費用・外部との契約・公開の方針・目標の水準が絡む）
- **起票**：当てる作業の Issue と、当てて見つかった不具合の Issue。「（未起票）」は、起票の文面を用意する前のもの
- **一部・未の行は起票する。** 同じ一覧に行を足す作業など、当てる手順が同じ行は 1 つの Issue にまとめてよい（#557 で人が決めた）。**起票の本文には、元の行の ID（`PRC-…`）を全部書く**（#486・#487 の `THR-…`・`REQ-…` と同じ）。順は、残りの見込みの大きいものから（#557 の「進め方」）

---

## 1. 仕様の適合と、仕様の MUST

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-OIDF-CTS | 仕様の適合のテスト：外部の正として、OP を Conformance Suite のテストのプランに通す | OpenID Foundation Conformance Suite（<https://gitlab.com/openid/conformance-suite>。OIDC・FAPI 1.0・FAPI 2.0・FAPI-CIBA） | `container/CTS`（25 プラン＋動的登録の組）、基準 `ResultBaseline.csv`・`ReviewBaseline.csv`、CI `conformance.yml`（master 宛ての PR と週 1 回）。`QUALITY.md` 2 節。相手は net10.0 版だけ（両版の差は E2E が測る） | 当てた | #350・#417・#426・#439 |
| PRC-OIDF-CERT | 認証（OpenID Certification）を受けて公表する | OpenID Foundation（<https://openid.net/certification/>。Self-Certification） | —（適合性テストは回しているが、認証は申し込んでいない） | 人が決める（費用と公開の方針。2026-12-21 に人に示し、作業が具体化する中で決めることにした。リリースの前の全プランの結果がそろってから決める） | — |
| PRC-SPEC-MUST | 仕様の MUST・SHALL を 1 行 1 要求で抜き出し、要求ごとに測るテストを持つ | requirement.md の 1〜11 節の仕様：FAPI 2.0 Security Profile・Message Signing、CIBA Core 1.0、OIDC Core 1.0、SAML 2.0（Core・Bindings・Profiles と Errata 05）、RFC 9126、RFC 9449、JARM、FAPI-CIBA、RFC 9700、RFC 9068（版と URL は requirement.md の各節の冒頭で確かめた） | [`ANALYSIS-IdP.requirement.md`](ANALYSIS-IdP.requirement.md)（`REQ-…`。12 節の集計）、否定のテスト `RT-469.*` | 当てた（判定が不適合の行は、requirement.md が Issue を持つ） | #469・#484・#485・#487・#588 |
| PRC-SPEC-PROFILE | プロファイルの要件が、どの登録種別 × どの口に掛かるかを表にする | FAPI 1.0・FAPI 2.0・FAPI-CIBA | [`ANALYSIS-IdP.profile.md`](ANALYSIS-IdP.profile.md) | 当てた | #496〜#504 |
| PRC-SPEC-MUST-OTHER | 要求の一覧に節の無い仕様の MUST を抜き出す | 実装しているが requirement.md に節の無い仕様：RFC 7009（失効）・RFC 7662（照会）・RFC 7636（PKCE）・RFC 8705（mTLS）・RFC 7523（JWT Bearer）・RFC 8628（Device）・RFC 8252（ネイティブ アプリ）・RFC 9207（`iss`）・RFC 9101（JAR）・RFC 7591（動的登録）・OIDC の Logout の 3 つの仕様（版は 2 節） | 個々の行は、ほかの仕様の行の中や回帰テストで測る（例 `REQ-RFC9700-2.1.1-1` が RFC 7636、`RT-545.1` が RFC 8252 §7.3） | 未（#557 の別のモデルのレビューで足した） | #607 |
| PRC-SAML-CONF | SAML の適合の要件（実装の型ごとの機能の表・識別子・暗号化した要素・署名と暗号の alg）に照らす | Conformance Requirements for the OASIS SAML V2.0（`saml-conformance-2.0-os`。OASIS Standard。2005-03-15）<https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf> §3・§4 | —（SAML には Conformance Suite に当たる外部の正が無い。requirement.md 5 節は Core・Bindings・Profiles の MUST から書いた） | 未（#557 の別のモデルのレビューで足した） | #605 |
| PRC-FIDO-CONF | WebAuthn・FIDO2 のサーバ（RP の側）の適合を、外部の道具で測る | FIDO Alliance の Conformance Self-Validation Testing（FIDO2 の Conformance Test Tool。<https://fidoalliance.org/certification/functional-certification/conformance/>） | —（WebAuthn の判定は、部品と `RT-561.*`・単体 `WebAuthnAssertionTests` が自前で測る） | 未（#557 の別のモデルのレビューで足した） | #608 |

## 2. 脅威モデル

原典：RFC 9700 <https://www.rfc-editor.org/rfc/rfc9700>（BCP 240。2025-01。Updated by は無い）、RFC 6819 <https://www.rfc-editor.org/rfc/rfc6819>（Informational。2013-01。RFC 9700 が更新した）、
OIDC Core 1.0 §16 <https://openid.net/specs/openid-connect-core-1_0.html>、FAPI 2.0 Attacker Model <https://openid.net/specs/fapi-attacker-model-2_0-final.html>、
Security and Privacy Considerations for the OASIS SAML V2.0（`saml-sec-consider-2.0-os`。OASIS Standard。2005-03-15）<https://docs.oasis-open.org/security/saml/v2.0/saml-sec-consider-2.0-os.pdf>、
OpenID Connect RP-Initiated Logout 1.0（Final。2022-09-12）<https://openid.net/specs/openid-connect-rpinitiated-1_0.html>・Front-Channel Logout 1.0（Final。2022-09-12）<https://openid.net/specs/openid-connect-frontchannel-1_0.html>・Back-Channel Logout 1.0（Final。errata set 1。2023-12-15）<https://openid.net/specs/openid-connect-backchannel-1_0.html>、
RFC 7591 OAuth 2.0 Dynamic Client Registration Protocol（2015-07）<https://www.rfc-editor.org/rfc/rfc7591>、W3C Web Authentication Level 3（Recommendation。2026-08-25）<https://www.w3.org/TR/webauthn-3/>、
STRIDE（Microsoft Threat Modeling Tool）<https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats>、LINDDUN <https://linddun.org/>。

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-RFC9700-4 | OAuth 2.0 の攻撃ごとに、対策と測るテストを持つ | RFC 9700 §4 | threat.md 1 節（`THR-RFC9700-*`） | 当てた | #486 |
| PRC-RFC6819-4 | OAuth 2.0 の脅威（クライアント・認可エンドポイント・トークン エンドポイント・認可の取得・更新・資源へのアクセス）ごとに、対策と測るテストを持つ | RFC 6819 §4.1〜§4.6 | —（RFC 9700 が更新した分は threat.md 1 節で当てたが、RFC 6819 の脅威ごとの行は無い） | 未 | #606 |
| PRC-RFC6819-5 | OAuth 2.0 のセキュリティの考慮（対策の側の一覧）に照らす | RFC 6819 §5 | —（同上） | 未 | #606 |
| PRC-OIDC-16 | OIDC の攻撃ごとに、対策と測るテストを持つ | OIDC Core 1.0 §16 | threat.md 3 節（`THR-OIDC-16.*`） | 当てた | #486 |
| PRC-FAPI2-AM | FAPI 2.0 の攻撃者モデルの攻撃者ごとに、守れているかを持つ | FAPI 2.0 Attacker Model | threat.md 4 節（`THR-FAPI2AM-*`） | 当てた | #486 |
| PRC-SAMLSEC-3 | SAML の脅威モデル（攻撃者の前提）に照らす | saml-sec-consider-2.0-os §3.3 | 脅威モデルと照らした行は無い。SAML は requirement.md 5 節の MUST と、XSW などの個々の Issue で当てた | 一部 | #605 |
| PRC-SAMLSEC-5 | SAML の Assertion とプロトコルの一般の考慮（サービス拒否・署名した要求）に照らす | saml-sec-consider-2.0-os §5 | `RT-400.1`（署名した要求の必須）、`RT-511.1`（保管の上限。OIDC の側。小さい上限で単独で回す） | 一部 | #605 |
| PRC-SAMLSEC-6.3 | HTTP Redirect・POST Binding の脅威（盗まれた Assertion・中間者・偽造・ブラウザの状態の露出・リプレイ・状態の改ざん）ごとに、対策と測るテストを持つ | saml-sec-consider-2.0-os §6.3・§6.4 | `RT-533.1`（リプレイ）・`RT-390.*`（応答の構造の改ざん）・`RT-484.*`・`RT-485.*`・`RT-529.*`（署名の付け替え）・`RT-449.*`（状態） | 一部（脅威ごとの行が無い） | #605 |
| PRC-SAMLSEC-6.1 | SOAP・PAOS・Artifact Binding の脅威に照らす | saml-sec-consider-2.0-os §6.1・§6.2・§6.5 | — | 当てない（MPAS は SOAP・PAOS・Artifact の Binding を実装しない。2026-12-21 に `CommonLibrary` を grep して確かめた。実装するなら当てる） | — |
| PRC-OIDC-LOGOUT | ログアウトの仕様の攻撃（オープン リダイレクト・ほかの RP のセッションを終えさせる・Logout Token の取り違え）ごとに、対策と測るテストを持つ | RP-Initiated Logout 1.0 §6、Front-Channel Logout 1.0 §5、Back-Channel Logout 1.0 §4 | testcase.md 2.3 節（OP のセッション。`RT-483.*`）、`RT-426.3`・`RT-455.1`・`RT-568.1` | 一部（攻撃ごとの行が無い）（#557 の別のモデルのレビューで足した） | #606 |
| PRC-RFC7591-5 | 動的登録の攻撃（登録の値の偽り・ほかのクライアントの装い・登録の口の乱用）ごとに、対策と測るテストを持つ | RFC 7591 §5 Security Considerations | `RT-364.*`（`sector_identifier_uri`）、`RT-430.4`・`RT-488.7`（読めない値）、`RT-526.1`（`software_statement`） | 一部（攻撃ごとの行が無い）（#557 の別のモデルのレビューで足した） | #606 |
| PRC-WEBAUTHN-13 | WebAuthn の RP の側の考慮（チャレンジ・オリジン・利用者の確認・資格情報の列挙）ごとに、対策と測るテストを持つ | WebAuthn Level 3 §13 Security Considerations・§14 Privacy Considerations | `RT-561.*`・単体 `WebAuthnAssertionTests`（利用者の確認）、`RT-570.*`（列挙） | 一部（#557 の別のモデルのレビューで足した） | #608 |
| PRC-TM-STRIDE | 手法で脅威を引き出す（なりすまし・改ざん・否認・情報の漏えい・サービス拒否・権限の昇格）：データの流れの図の要素ごとに、外の出典の一覧で拾えない脅威を探す | STRIDE | —（threat.md は仕様が挙げる脅威から書き、手法で引き出していない） | 未（#557 の別のモデルのレビューで足した） | #610 |
| PRC-TM-LINDDUN | プライバシーの脅威を手法で引き出す（Linking・Identifying・Non-repudiation・Detecting・Data Disclosure・Unawareness・Non-compliance） | LINDDUN | —（pairwise の `sub`・同意・個人データの削除は、個々の Issue で当てた） | 未（#557 の別のモデルのレビューで足した） | #610 |

## 3. 検証基準（OWASP ASVS 5.0.0）

原典：OWASP Application Security Verification Standard 5.0.0（2025-05-30）<https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en>。章は V1〜V17。
**threat.md 5・6・11 節は、V3・V6・V7・V8・V9・V10・V11 の L1・L2 の要件を 1 行ずつ持つ**（L3 は書かない）。ほかの章は、要件ごとの行が無い。

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-ASVS-LEVEL | 目標とする水準（L1・L2・L3）を決める | ASVS 5.0.0 の水準 | threat.md は L1・L2 だけを当てている | 人が決める（L3 まで当てるか。2026-12-21 に人に示し、作業が具体化する中で決めることにした。**#599 で、V8・V11 も L1・L2 だけにすると人が決めた**（L3 は後から行を足せる）。#600 の章は、L3 の要件に当たったときに決める） | #599 |
| PRC-ASVS-V1 | 符号化と無害化 | ASVS 5.0.0 V1 Encoding and Sanitization | threat.md 12 節（`THR-ASVS-1.*`） | 当てた（L1・L2） | #600 |
| PRC-ASVS-V2 | 入力の検証と業務のロジック | ASVS 5.0.0 V2 Validation and Business Logic | threat.md 12 節（`THR-ASVS-2.*`）、利用者の項目の確かめは configuration.md 2.4 節 | 当てた（L1・L2。2.4.1 は不適合で #650） | #600・#650 |
| PRC-ASVS-V3 | Web のフロントエンドのセキュリティ | ASVS 5.0.0 V3 Web Frontend Security | threat.md 6 節（`THR-ASVS-3.*`） | 当てた（L1・L2） | #486・#565・#566・#576 |
| PRC-ASVS-V4 | API と Web サービス | ASVS 5.0.0 V4 API and Web Service | threat.md 13 節（`THR-ASVS-4.*`） | 当てた（L1・L2。4.1.1 は不適合で #651、4.1.2 は #652） | #600・#651・#652 |
| PRC-ASVS-V5 | ファイルの取り扱い | ASVS 5.0.0 V5 File Handling | — | 当てない（利用者からファイルを受ける口が無い。2026-12-21 に、両版の `IFormFile`・`HttpPostedFile`・`multipart` を grep して確かめた。口を足すなら当てる） | — |
| PRC-ASVS-V6 | 認証 | ASVS 5.0.0 V6 Authentication | threat.md 6 節（`THR-ASVS-6.*`） | 当てた（L1・L2） | #486・#567・#569・#570 |
| PRC-ASVS-V7 | セッションの管理 | ASVS 5.0.0 V7 Session Management | threat.md 6 節（`THR-ASVS-7.*`） | 当てた（L1・L2） | #486・#559・#568・#579 |
| PRC-ASVS-V8 | 認可（機能・データの単位で、利用者・管理者の権限を確かめる） | ASVS 5.0.0 V8 Authorization | threat.md 11 節（`THR-ASVS-8.*`）、認可の規則は configuration.md 6 節 | 当てた（L1・L2） | #599 |
| PRC-ASVS-V9 | 自己完結型のトークン | ASVS 5.0.0 V9 Self-contained Tokens | threat.md 5 節（`THR-ASVS-9.*`） | 当てた（L1・L2） | #486・#550 |
| PRC-ASVS-V10 | OAuth と OIDC | ASVS 5.0.0 V10 OAuth and OIDC | threat.md 5 節（`THR-ASVS-10.*`） | 当てた（L1・L2） | #486・#544・#555・#556 |
| PRC-ASVS-V11 | 暗号（アルゴリズム・鍵の長さ・乱数・定数時間の比較・保管の秘密のハッシュ） | ASVS 5.0.0 V11 Cryptography | threat.md 11 節（`THR-ASVS-11.*`）、暗号の目録は configuration.md 7 節 | 当てた（L1・L2。11.3.2・11.3.3・11.4.4 は不適合で #646） | #599・#646 |
| PRC-ASVS-V12 | 安全な通信 | ASVS 5.0.0 V12 Secure Communication | threat.md 13 節（`THR-ASVS-12.*`）、配備で決めるものは `13_CONFIGURATION.md` 11 節「配備で決めるもの」 | 当てた（L1・L2） | #600 |
| PRC-ASVS-V13 | 構成 | ASVS 5.0.0 V13 Configuration | threat.md 13 節（`THR-ASVS-13.*`）、`13_CONFIGURATION.md` 11 節「配備で決めるもの」 | 当てた（L1・L2） | #600 |
| PRC-ASVS-V14 | データの保護 | ASVS 5.0.0 V14 Data Protection | threat.md 14 節（`THR-ASVS-14.*`）、データの分類と保護は configuration.md 8 節 | 当てた（L1・L2） | #600 |
| PRC-ASVS-V15 | 安全なコーディングと設計（依存の管理を含む） | ASVS 5.0.0 V15 Secure Coding and Architecture | threat.md 14 節（`THR-ASVS-15.*`）、重い処理と備えは configuration.md 8.3 節 | 当てた（L1・L2。15.1.1・15.1.2・15.2.1 は不適合で #656、15.3.2 は #653） | #600・#653・#656 |
| PRC-ASVS-V16 | セキュリティのログとエラーの扱い | ASVS 5.0.0 V16 Security Logging and Error Handling | threat.md 14 節（`THR-ASVS-16.*`）、ログの目録は `13_CONFIGURATION.md` 11 節「ログの目録」 | 当てた（L1・L2。16.2.2 は不適合で #655。16.3.1・16.3.2 は #654、16.4.1 は #657 で直した） | #600・#654・#655・#657 |
| PRC-ASVS-V17 | WebRTC | ASVS 5.0.0 V17 WebRTC | — | 当てない（WebRTC を使わない。2026-12-21 に、両版の `RTCPeerConnection`・`getUserMedia` を grep して確かめた） | — |

## 4. 検査の手順（OWASP WSTG）

原典：OWASP Web Security Testing Guide v4.2（最新の安定版。5.0 は開発中）<https://wstg.owasp.org/v4.2/>。
**v4.2 には OAuth の検査の節が無い**（OAuth・OIDC は 1〜3 節の出典で当てる）。章は 4.1〜4.12。
**WSTG は手順書で、確かめる要件は ASVS 5.0.0（3 節）が持つ。** そのため、ASVS と重なる章（4.3〜4.11）は「当てない（ASVS で当てる）」とし、**WSTG でしか見ない観点は、次の 2 つで拾う**（#557 で人が決めた）

- **差分の洗い出し**：WSTG v4.2 の検査 ID を 1 回だけ見て、ASVS 5.0.0 の要件・threat.md の行に当たる先の無いものだけを拾い、**threat.md にだけ行を足す**（ID は `THR-WSTG-<検査の節>-<番号>`。例 `THR-WSTG-4.2.6-1`）。**本書には WSTG の細目を置かない**（ASVS の細目を持つ threat.md と並べると、二重の管理になる）。対応の全表も作らない。ASVS と重ならない 4.1・4.2 の章もこの作業で拾い、拾い終えたら、2 行を「当てない（差分は threat.md の `THR-WSTG-…` に足した）」で閉じる
- **見直しの契機**：WSTG 5.0 が安定版になったら、本節を見直す（13 節）

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-WSTG-4.1 | 情報の収集の検査（サーバ・枠組みの識別、メタファイル・ページの中身からの漏えい、入口と経路の洗い出し） | WSTG v4.2 §4.1 Information Gathering | —（ASVS と重ならない章） | 未（#557 で足した） | #603 |
| PRC-WSTG-4.2 | 構成と配備の管理の検査（HTTP メソッド、HSTS、管理の口の洗い出し、拡張子・バックアップ・参照されないファイル、ファイルの権限、サブドメインの乗っ取り、クラウドのストレージ） | WSTG v4.2 §4.2 Configuration and Deployment Management Testing | `RT-565.*`（HSTS などのヘッダ）。ほかは配備と重なる | 未（#557 で足した） | #603 |
| PRC-WSTG-4.3 | ID の管理の検査（登録・アカウントの列挙・利用者名の規則） | WSTG v4.2 §4.3 Identity Management Testing | 個々の Issue：`RT-570.*`（列挙） | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.4 | 認証の検査 | WSTG v4.2 §4.4 Authentication Testing | ASVS V6 の行（`PRC-ASVS-V6`）と重なる分 | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.5 | 認可の検査（認可の迂回・権限の昇格・IDOR） | WSTG v4.2 §4.5 Authorization Testing | ASVS V8 の行（`PRC-ASVS-V8`）と重なる分 | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.6 | セッションの管理の検査 | WSTG v4.2 §4.6 Session Management Testing | ASVS V7 の行（`PRC-ASVS-V7`）と重なる分 | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.7 | 入力の検証の検査 | WSTG v4.2 §4.7 Input Validation Testing | testcase.md 2.4 節（#488） | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.8 | エラーの扱いの検査 | WSTG v4.2 §4.8 Testing for Error Handling | ASVS V16 の行（`PRC-ASVS-V16`）と重なる分 | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.9 | 弱い暗号の検査 | WSTG v4.2 §4.9 Testing for Weak Cryptography | ASVS V11 の行（`PRC-ASVS-V11`）と重なる分 | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.10 | 業務のロジックの検査 | WSTG v4.2 §4.10 Business Logic Testing | testcase.md 2.3 節（状態遷移の表。#483） | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.11 | クライアント側の検査 | WSTG v4.2 §4.11 Client-side Testing | ASVS V3 の行（`PRC-ASVS-V3`）と重なる分 | 当てない（ASVS の同じ章で当てる。ASVS に当たる先の無い検査 ID は、差分の洗い出しで拾う） | #603 |
| PRC-WSTG-4.12 | API の検査（GraphQL） | WSTG v4.2 §4.12 API Testing（§4.12.1 Testing GraphQL だけ） | — | 当てない（GraphQL を実装しない。2026-12-21 に grep で確かめた。API の一般の検査は `PRC-OWASP-API`） | — |

## 5. 認証と連携の指針（NIST SP 800-63B-4・800-63C-4）

原典：NIST SP 800-63B-4 Digital Identity Guidelines: Authentication and Authenticator Management（Final。2025-07。SP 800-63B を置き換えた）<https://csrc.nist.gov/pubs/sp/800/63/b/4/final>。節は PDF の目次で確かめた。

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-NIST63B-2 | 目標とする認証の保証の水準（AAL1〜AAL3）を決める | SP 800-63B-4 §2 Authentication Assurance Levels | — | 人が決める（どの AAL を目標にするか。2026-12-21 に人に示し、作業が具体化する中で決めることにした。目標の FAL と一緒に、#609 の着手の前に決める） | — |
| PRC-NIST63B-3 | 認証器の種類ごとの要件（パスワード・ルックアップ シークレット・帯域外・OTP・暗号の認証器）と一般の要件（レート制限・フィッシング耐性・リプレイ耐性・乱数） | SP 800-63B-4 §3（§3.1.1〜§3.1.7・§3.2.2・§3.2.5・§3.2.7・§3.2.12） | ASVS V6 の行（`PRC-ASVS-V6`）と重なる分 | 一部（NIST の節ごとの行が無い） | #609 |
| PRC-NIST63B-4 | 認証器の結び付け・アカウントの回復・紛失・失効と、その通知 | SP 800-63B-4 §4 Authenticator Event Management | 個々の Issue：`RT-568.2`・`.3`（要素の追加・削除の再認証） | 一部 | #609 |
| PRC-NIST63B-5 | セッションの管理（Cookie・アクセス トークン・再認証・監視） | SP 800-63B-4 §5 Session Management | ASVS V7 の行（`PRC-ASVS-V7`）と重なる分 | 一部 | #609 |
| PRC-NIST63B-6 | 認証器への脅威と、その緩和策 | SP 800-63B-4 §6 Threats and Security Considerations | — | 未 | #609 |
| PRC-NIST63C | 連携とアサーション（連携の保証の水準 FAL・アサーションの保護・RP と IdP の信頼の結び方）に照らす。MPAS は IdP と、ID 連携の RP・SP の両方の役を持つ | NIST SP 800-63C-4 Digital Identity Guidelines: Federation and Assertions（Final。2025-07）<https://csrc.nist.gov/pubs/sp/800/63/c/4/final> | — | 未（目標とする FAL は、`PRC-NIST63B-2` の AAL と一緒に人が決める）（#557 の別のモデルのレビューで足した） | #609 |

## 6. JWT・OAuth の改訂・XML 署名・API

原典：RFC 8725 <https://www.rfc-editor.org/rfc/rfc8725>（BCP 225。2020-02。Updated by は無い）、draft-ietf-oauth-rfc8725bis-10（2026-08-21。RFC Editor の待ち行列。承認されると RFC 8725 を置き換える）<https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/>、
OWASP API Security Top 10 2023 <https://owasp.org/API-Security/editions/2023/en/0x11-t10/>、
draft-ietf-oauth-v2-1-18（2026-12-11。Internet-Draft）<https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/>、RFC 10017 OAuth 2.0 for Browser-Based Applications（BCP 212。2026-08）<https://datatracker.ietf.org/doc/draft-ietf-oauth-browser-based-apps/>、
XML Signature Best Practices（W3C Working Group Note。2013-04-11）<https://www.w3.org/TR/xmldsig-bestpractices/>。

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-RFC8725 | JWT の攻撃ごとに、対策と測るテストを持つ | RFC 8725 §2・§3 | threat.md 2 節（`THR-RFC8725-*`）。部品の側は OpenTouryo#756 | 当てた | #486 |
| PRC-RFC8725BIS | JWT BCP の改訂の草案で足された攻撃・対策に照らす | draft-ietf-oauth-rfc8725bis-10 | — | 未（RFC として出たら、PRC-RFC8725 の行を置き換える） | #607 |
| PRC-OAUTH21 | OAuth 2.1 の草案で、MUST に変わったものと廃止したもの（Implicit・ROPC）に照らす | draft-ietf-oauth-v2-1-18 | 21 群（`Tests/E2ETests/Tests/OAuth21/`。残るものと廃止したものの既定）、`RT-506.*`・`RT-508.*`（公開クライアント） | 一部（草案の節ごとの行が無い。RFC として出たら版を直す）（#557 の別のモデルのレビューで足した） | #607 |
| PRC-RFC10017 | ブラウザで動くアプリ（SPA）を相手にする認可サーバの側の要件に照らす | RFC 10017 | `RT-506.*`・`RT-507.*`・`RT-508.*`（秘密を持たないクライアントの更新・PAR・失効）、`RT-555.1`（同意を飛ばさない） | 一部（節ごとの行が無い）（#557 の別のモデルのレビューで足した） | #607 |
| PRC-XMLDSIG-BP | XML 署名の実装の落とし穴（署名した要素だけを使う・変換の制限・外部の参照・DTD）に照らす | XML Signature Best Practices | 部品の側は OpenTouryo#753・OpenTouryo#770。MPAS の側は `RT-484.*`・`RT-485.1`・`RT-529.*` | 一部（節ごとの行が無い）（#557 の別のモデルのレビューで足した） | #605 |
| PRC-OWASP-API | API の上位 10 の弱点（オブジェクトの単位の認可・認証・資源の消費・機能の単位の認可・SSRF・構成・外の API の消費など）に照らす | OWASP API Security Top 10 2023（API1〜API10） | threat.md 15 節（API1〜API10 と脅威の行の対応の表） | 当てた（対応の表。API2・API4・API6 は #650、API8 は #651・#652 の不適合の行に結び付く。API7・API10 の #653 は直した） | #600・#650・#651・#652・#653 |

## 7. 既知の攻撃の型（研究）

**研究で見つかった攻撃は、多くが後の仕様に取り込まれた**（RFC 9700・FAPI 2.0 Attacker Model）。取り込まれた分は 2 節で当たる。残りを見るのは、論文の攻撃ごとに照らすときである。

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-RES-XSW | SAML の署名の付け替え（XML Signature Wrapping）の型ごとに、SP・IdP の役で断るかを測る | Somorovsky ほか "On Breaking SAML: Be Whoever You Want to Be"（USENIX Security 2012）<https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/somorovsky> | `RT-484.*`・`RT-485.1`・`RT-529.*`、部品の側は OpenTouryo#753 | 一部（論文の攻撃の型ごとの行が無い） | #605 |
| PRC-RES-SAMLPARSE | SAML の解析の差（署名を確かめる XML の読み手と、値を取り出す読み手が別）で、任意の利用者としてサインインする型 | GitHub Security Lab "Sign in as anyone: Bypassing SAML SSO authentication with parser differentials"（2025-03-12。ruby-saml の CVE-2025-25291・CVE-2025-25292）<https://github.blog/security/sign-in-as-anyone-bypassing-saml-sso-authentication-with-parser-differentials/> | `RT-485.1`（NameID の中のコメント）、部品の側は OpenTouryo#753・OpenTouryo#770 | 一部（MPAS と部品が同じ XML の読み手で署名と値を扱うかを、型として確かめた行が無い）（#557 の別のモデルのレビューで足した） | #605 |
| PRC-RES-NOAUTH | ID 連携で、上流の変えられるクレーム（メアド）を主体の識別子にし、ほかの利用者に結び付く型 | Descope "nOAuth: How Microsoft OAuth Misconfiguration Can Lead to Full Account Takeover"（2023-06-20）<https://www.descope.com/blog/post/noauth> | —（ID 連携の結び付けは #562 で 2FA の利用者を自動で結び付けないようにした。型として確かめた行は無い） | 未（#557 の別のモデルのレビューで足した） | #606 |
| PRC-RES-OAUTH | OAuth 2.0 の形式的な分析で見つかった攻撃（ミックスアップ・307 のリダイレクト・state の漏えいなど） | Fett・Küsters・Schmitz "A Comprehensive Formal Security Analysis of OAuth 2.0"（ACM CCS 2016）<https://arxiv.org/abs/1601.01229> | RFC 9700 に取り込まれた分は `PRC-RFC9700-4`（`THR-RFC9700-4.4-*`・`4.12-1` など） | 一部 | #606 |
| PRC-RES-OIDC | OIDC の形式的な分析で見つかった攻撃と、示された指針 | Fett・Küsters・Schmitz "The Web SSO Standard OpenID Connect: In-Depth Formal Security Analysis and Security Guidelines"（IEEE CSF 2017）<https://arxiv.org/abs/1704.08539> | OIDC Core §16 の行（`PRC-OIDC-16`）と重なる分 | 一部 | #606 |
| PRC-RES-FAPI1 | FAPI（1.0）の形式的な分析で見つかった攻撃 | Fett・Hosseyni・Küsters "An Extensive Formal Security Analysis of the OpenID Financial-grade API"（S&P 2019）<https://arxiv.org/abs/1901.11520> | FAPI 2.0 Attacker Model の行（`PRC-FAPI2-AM`）と重なる分 | 一部 | #606 |
| PRC-RES-FAPI2 | FAPI 2.0（Security Profile・Message Signing・DCR・DCM・FAPI-CIBA）の形式的な分析の前提と結果 | OpenID Foundation "Formal Security Analysis of the OpenID Financial-grade API 2.0"（2022-10）・"Formal Security Analysis of FAPI 2.0 Message Signing, DCR, DCM and FAPI-CIBA"（2023-10）<https://openid.net/developers/security-analysis/> | FAPI 2.0 Attacker Model の行（`PRC-FAPI2-AM`）と重なる分 | 一部（分析の前提（攻撃者の能力・配備の前提）と照らした行が無い） | #606 |

## 8. 似た製品の過去の脆弱性

**別の実装で実際に起きた弱点を、MPAS の同じ口・同じ判定に当てて確かめる**（水平展開）。原典は GitHub Advisory Database <https://github.com/advisories>（件数は 2026-12-21 の検索の数で、ほかのパッケージの advisory も混じる）。

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-CVE-KEYCLOAK | Keycloak の advisory を、MPAS の同じ口に当てる | GitHub Advisory Database（`org.keycloak:keycloak-core`・`keycloak-services`・`keycloak-saml-core`。重ねを除いて 187 件。2026-12-29 の検索） | [`ANALYSIS-IdP.cve.md`](ANALYSIS-IdP.cve.md) の 4 節（180 件。当たらない 84・守る 85（うち測らない 23）・当たる 7・当たる（受け入れた）4）。`keycloak-saml-core` の 7 件は 2 節。守る型のうち測るテストが無かったものを `RT-597.5`〜`.9` に足した。脅威は `ANALYSIS-IdP.threat.md` の `THR-CVE-KC-1`〜`9` | 当てた | #597・#624・#625・#626・#627・#628・#630 |
| PRC-CVE-DUENDE | Duende IdentityServer の advisory を当てる | 同（`Duende.IdentityServer`。2 件） | [`ANALYSIS-IdP.cve.md`](ANALYSIS-IdP.cve.md) の 3 節（守る 2。`RT-597.2`・`RT-597.3` を足した） | 当てた | #597 |
| PRC-CVE-SPRINGAS | Spring Authorization Server の advisory を当てる | 同（`spring-security-oauth2-authorization-server`。2026-12-29 の検索で 3 件） | [`ANALYSIS-IdP.cve.md`](ANALYSIS-IdP.cve.md) の 3 節（守る 3（うち測らない 1）。`RT-597.4` を足した） | 当てた | #597 |
| PRC-CVE-NODEOIDC | node-oidc-provider の advisory を当てる | 同（パッケージ `oidc-provider`（npm）。2026-12-29 の検索で 0 件。2026-12-21 の 9 件は語の検索で、ほかのパッケージの advisory だった） | [`ANALYSIS-IdP.cve.md`](ANALYSIS-IdP.cve.md) の 3 節（当てる advisory が無い） | 当てた | #597 |
| PRC-CVE-SAML | SAML の実装の advisory を当てる（解析の差の型が多い） | 同（`ruby-saml`・`robrichards/xmlseclibs`・node-saml の系統・`samlify`・`Sustainsys.Saml2`・`Kentor.AuthServices`・`org.keycloak:keycloak-saml-core`・`pysaml2`・`xml-crypto`。重ねを除いて 44 件。`ITfoxtec.Identity.Saml2`・`python3-saml` は 0 件。2026-12-29 の検索。`pysaml2`・`xml-crypto`・`Kentor.AuthServices` は #597 で足した） | [`ANALYSIS-IdP.cve.md`](ANALYSIS-IdP.cve.md) の 2 節（当たらない 14・守る 28（うち測らない 2）・当たる 2）。測るテストが無かった 6 つの型を `RT-597.1` に足した。脅威は `THR-CVE-SAML-1`〜`10` | 当てた | #597・OpenTouryo#863 |
| PRC-CVE-IDMODEL | .NET の JWT の検証の部品の advisory を当てる（MPAS と同じ .NET で、Open棟梁 の部品と同じ役） | 同（`System.IdentityModel.Tokens.Jwt`・`Microsoft.IdentityModel.JsonWebTokens`。同じ 2 件が両方に載る。`Microsoft.IdentityModel.Tokens` は 0 件。`OpenIddict` の検索の 1 件は別のパッケージ。#557 の別のモデルのレビューで足した） | [`ANALYSIS-IdP.cve.md`](ANALYSIS-IdP.cve.md) の 3 節（当たらない 2。MPAS は JWE を受けず、部品の版も修正版より新しい） | 当てた | #597 |

## 9. テストの技法

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-TECH-STATE | 状態遷移のテスト：使い切りの値・セッション・鍵を「状態 × 出来事」で網羅する | testcase.md 2.2 節の技法（#469） | testcase.md 2.3 節（`RT-483.*`。全マスを埋めた） | 当てた | #483 |
| PRC-TECH-COMB | 組み合わせのテスト（ペアワイズ）：プロファイル × alg × クライアント認証 × 送信者の拘束 × response_mode | NIST SP 800-142 Practical Combinatorial Testing（2010-10）<https://csrc.nist.gov/pubs/sp/800/142/final> | — | 未 | #489 |
| PRC-TECH-INTEROP | 相互運用・差分：ほかの実装を相手に一巡を回し、振る舞いを突き合わせる | testcase.md 2.2 節の技法（#469） | `RT-470.*`（Keycloak を上流・下流に入れた一巡）、OpenTouryo#762 | 一部（相手は Keycloak だけ） | #470・#611 |
| PRC-TECH-MUTATION | ミューテーション テスト：検証の処理を変えたら、テストが落ちるか | Stryker.NET（5.2.0。<https://stryker-mutator.io/docs/stryker-net/introduction/>） | 直した分岐を直す前の版に戻して、回帰テストが落ちることを確かめる（コミットのたびに手で） | 一部（自動の変異は回していない。E2E はサイトを外から叩くので、Stryker.NET が直に測れるのは単体テストの範囲） | #598 |
| PRC-TECH-FUZZ | ファジング：文法に沿って入力を作り、読めない入力で落ちないか（500・例外）を測る | SharpFuzz <https://github.com/Metalnem/sharpfuzz>（.NET 8 以上） | testcase.md 2.4 節（読めない入力の表。#488）は手で作った近似 | 一部 | #601 |
| PRC-TECH-PBT | 性質ベースのテスト：作る → 読む の往復、不変の性質を、生成した入力で測る | FsCheck <https://fscheck.github.io/FsCheck/>（xUnit の統合あり） | — | 未 | #601 |
| PRC-TECH-VECTORS | 暗号の既知の攻撃のテスト ベクタ（ECDSA・RSA・AES-GCM などの不正な入力）で、署名の検証と復号が断るかを測る | Project Wycheproof（C2SP）<https://github.com/C2SP/wycheproof> | —（署名の検証と復号は Open棟梁 の部品と .NET が持つ。部品の側で当てるのが主） | 未（#557 の別のモデルのレビューで足した） | #601 |

## 10. 静的・動的な検査と、供給網

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-TOOL-CODEQL | 静的解析（C#） | CodeQL <https://docs.github.com/en/code-security/code-scanning/introduction-to-code-scanning/about-code-scanning-with-codeql> | リポジトリの設定で、既定のセットアップを有効にした（`actions`・`csharp`・`javascript-typescript`、照会のセットは `default`。develop への push・PR・週 1 回。2026-12-29。Open棟梁 と同じ形）。初回（develop の e92914d5）の 52 件を仕分けた：誤検知 43 件・テストのコード 1 件・第三者のライブラリの中で直さない 8 件（最新の jQuery Validation・画面が読まない IntelliSense 用のファイル）。net10.0 版の同梱の jQuery Validation の 2 件は、版を上げれば閉じると見ていたが、1.21.0 でも同じ規則（`js/unsafe-jquery-plugin`）が出た（版を上げて直したのは、別の公表済みの XSS の GHSA-rrj2-ph5q-jxw2。CodeQL の警告とは別のもの）ので、net48 版の同じ警告と同じ理由で閉じた。develop へのマージ（7f66792f）の後に、メソッドを明示した 6 つの口に出た CSRF の規則（`cs/web/missing-token-validation`）の 6 件は、誤検知として閉じた。閉じた理由は Security タブの警告に書いた。**PR の解析は、変えた行に当たる警告だけを出す** | 当てた | #602 |
| PRC-TOOL-NETANALYZERS | .NET のコード分析のセキュリティの規則（CA2xxx・CA3xxx・CA5xxx）をビルドで効かせる | .NET の code analysis の security rules <https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/security-warnings> | net10.0 の `NetCoreLibrary.csproj`・`MultiPurposeAuthSiteCore.csproj` で `AnalysisModeSecurity=All`（警告 0 を保つ）。有効にしたときの 17 か所は、受ける HTTP のメソッドを明示して直すか、仕様の節・設計の理由を `SuppressMessage` の `Justification` に書いて抑えた。証明書の失効を確かめない HttpClient（CA5399）は、#618 で要求先の分類ごとに設定で確かめられるようにし（`CheckCertificateRevocationFor*`。既定は確かめない）、抑えを外した | 一部（net48 版は旧形式の csproj なので対象にしない。共有のコード（`CommonLibrary`）は net10.0 の側で見るが、net48 版だけのコード（サイトのコントローラなど）はビルドの検査の外。CodeQL は見る） | #602・#618 |
| PRC-TOOL-ZAP | 動的な検査：動く IdP に、スキャナを当てる | OWASP ZAP（<https://www.zaproxy.org/docs/>。GitHub Action の `zaproxy/action-baseline`・`zaproxy/action-api-scan`） | — | 未 | #604 |
| PRC-SUP-DEPS | 依存パッケージの脆弱性 | GitHub の Dependabot security updates、`dotnet list package --vulnerable` | CI `vulnerable-packages.yml`、Dependabot security updates は有効（2026-12-21 に `gh api` で確かめた）、`AGENTS.md`「依存パッケージの脆弱性を見つけたら」 | 当てた（net48 の `packages.config` と Open棟梁 の DLL は監査に出ない。`AGENTS.md`） | — |
| PRC-SUP-SECRET | 秘密のスキャン | GitHub の secret scanning・push protection | `.github/secret_scanning.yml`、secret scanning と push protection は有効（同上） | 当てた | — |
| PRC-SUP-ACTIONS | ワークフローの権限と、第三者のアクションの固定 | GitHub Actions の security hardening | `AGENTS.md`「GitHub Actions を書き足すとき」（`permissions:` の明記・SHA での固定・`pull_request_target` を使わない） | 当てた | — |
| PRC-SUP-SCORECARD | リポジトリの開発の過程の健全性（ブランチの保護・依存の更新・署名・アクションの固定など）を、点数で測る | OpenSSF Scorecard <https://github.com/ossf/scorecard>（GitHub Action `ossf/scorecard-action`） | `.github/workflows/scorecard.yml`（結果は公開しない。`publish_results: false`。人の判断。公開しないので、全体の点数は出ず、検査ごとの点数を SARIF とコード スキャンで見る）。初回（PR #619。PR では 11 の検査）：Dependency-Update-Tool 0（依存の版の更新の設定 `dependabot.yml` が無い。Dependabot は security updates だけ）、SAST 0（マージした PR に静的解析が付いていない。CodeQL を有効にしたので、マージが進むと上がる）、Fuzzing 0（#601）、Binary-Artifacts 9（`root/programs/nuget.exe`）、Pinned-Dependencies 7（`container/E2E/app`・`container/Stub/app` の Dockerfile の基のイメージを digest で固定していない）、ほかの 6 つ（License・Packaging・Token-Permissions・Dangerous-Workflow・Security-Policy・Vulnerabilities）は満点か対象外。Branch-Protection（既定のトークンでは読めない）・Code-Review・Maintained などは、develop の実行で測る | 当てた（点数は上げていない） | #602 |

## 11. 第三者の検査

| ID | プラクティス | 出典 | 当て方 | 状態 | 起票 |
|---|---|---|---|---|---|
| PRC-3RD-PENTEST | ペネトレーション テスト | NIST SP 800-115 Technical Guide to Information Security Testing and Assessment（2008-09）<https://csrc.nist.gov/pubs/sp/800/115/final> | — | 人が決める（費用・外部との契約。2026-12-21 に人に示し、作業が具体化する中で決めることにした。確かめ方の一覧が閉じてから決める） | — |
| PRC-3RD-BOUNTY | 脆弱性の報奨金 | —（ISO/IEC 29147 は、2026-12-21 に原典のページを読めず、版を確かめていない） | `SECURITY.md`・`Security.ja.md`（Private vulnerability reporting で受ける） | 人が決める（費用・公開の方針。2026-12-21 に人に示し、作業が具体化する中で決めることにした。確かめ方の一覧が閉じてから決める） | — |

---

## 12. 集計（2026-12-21。別のモデルのレビューの後。2026-12-29 に #602 の 3 行と、#597 の 8 節の 6 行を直した）

| 節 | 行 | 当てた | 一部 | 未 | 当てない | 人が決める |
|---|---:|---:|---:|---:|---:|---:|
| 1. 仕様の適合と MUST | 7 | 3 | 0 | 3 | 0 | 1 |
| 2. 脅威モデル | 14 | 3 | 6 | 4 | 1 | 0 |
| 3. ASVS 5.0.0 | 18 | 5 | 10 | 0 | 2 | 1 |
| 4. WSTG v4.2 | 12 | 0 | 0 | 2 | 10 | 0 |
| 5. NIST SP 800-63B-4・800-63C-4 | 6 | 0 | 3 | 2 | 0 | 1 |
| 6. JWT・OAuth の改訂・XML 署名・API | 6 | 1 | 4 | 1 | 0 | 0 |
| 7. 既知の攻撃の型 | 7 | 0 | 6 | 1 | 0 | 0 |
| 8. 似た製品の過去の脆弱性 | 6 | 6 | 0 | 0 | 0 | 0 |
| 9. テストの技法 | 7 | 1 | 3 | 3 | 0 | 0 |
| 10. 静的・動的な検査と供給網 | 7 | 5 | 1 | 1 | 0 | 0 |
| 11. 第三者の検査 | 2 | 0 | 0 | 0 | 0 | 2 |
| 計 | 92 | 24 | 33 | 17 | 13 | 5 |

- **出典の候補の拾い漏れは、別のモデル（claude-sonnet-5-5）でレビューした**（#557 の完了の条件）。採った候補で 18 行を足し（作成の時点は 71 行）、`PRC-SAMLSEC-3` の状態を直した。WSTG は、指摘（ASVS への参照だけの「一部」は閉じない）を受けて、ASVS と重なる 9 行を「当てない」にし、抜けていた 3 章（4.1・4.2・4.12）を足した（人の判断。4 節の冒頭）。行を足したら、ここを数え直す
- 「一部」「未」の 58 行は、#557 で、当てる作業のまとまりごとに 15 件（#597〜#611）を起票した（人の判断）。組み合わせのテストの行は #489 を使う。WSTG の「当てない」の 9 行も、差分の洗い出しの #603 を指す
- 「人が決める」の 5 行は、2026-12-21 に人に示した（#557 の完了の条件）。今は決めず、作業が具体化する中で決める（人の判断。決める時機は各行に書いた）
- 部品（Open棟梁 の `Public.Security`・`Framework.Authentication`）の側の一覧は、OpenTouryoProject/OpenTouryo#852 で作る

## 13. 本書の直し方

- **行の状態を変えたら、そのコミットで「起票」の列と 12 節の集計を直す。** 一部・未から当てたにするのは、当て方の列が指す一覧に全項目の判定がそろったとき
- **出典の版が変わったら**（RFC の改訂・ASVS・WSTG・NIST の新しい版）、版を確かめて行を直し、足された章の行を起こす（例：rfc8725bis が RFC になったら `PRC-RFC8725` を置き換える。WSTG 5.0 が出たら 4 節を直す）
- **新しい出典を足すときも、一次情報で版と節を確かめる。** 二次情報だけの行は作らない。RFC は errata（rfc-editor.org の errata のページ）と「Updated by」も見る
- **別のモデルのレビューで挙がったが、原典を確かめられなかった候補は、行にしていない**（2026-12-21。#557 の完了コメントに書く）
