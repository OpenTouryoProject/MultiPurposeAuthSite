# ANALYSIS-IdP.md — IdP / STS 実装の分析（入口）

対象: `root/programs` の IdP / STS 実装
（`CommonLibrary` ＋ `MultiPurposeAuthSiteCore`（net10.0）＋ `MultiPurposeAuthSite`（net48））

**IdP / STS としてのプロトコルの実装を、どの観点で分析した文書がどこに在るか**を示す入口である。
#399 で、1 本だった分析を、観点ごとの文書に分けた（`ANALYSIS-IdP/` の下）。

| 文書 | 何を書くか | 状態 |
|---|---|---|
| [`ANALYSIS-IdP.history.md`](ANALYSIS-IdP/ANALYSIS-IdP.history.md) | **#399 までの分析と対応の記録**（A. 応答形式・B. 異常系・C. セキュリティ・D. 機能不足・E. 品質、近代化ロードマップ）。**項目の ID（A-1〜E-18）は、ここに在る** | 記録（#399 で最新化して移した） |
| [`ANALYSIS-IdP.function.md`](ANALYSIS-IdP/ANALYSIS-IdP.function.md) | 機能（OAuth2・OIDC・FAPI・SAML2 など）ごとの、**標準の仕様からのズレ**（未対応・既定の違い・意図的な違い・独自拡張・残っている不適合）。**#399 の後に見つけたズレは、ここに書く** | #399 で作成 |
| [`ANALYSIS-IdP.configuration.md`](ANALYSIS-IdP/ANALYSIS-IdP.configuration.md) | 登録（metadata）・サーバ全体の設定（option）の独自仕様、UserStore と STS のデータ構造、クライアントの設定の在りか（構成と DB）、管理画面と動的登録で変えられる項目の差、スキーマの無い JSON | #399 で作成 |
| [`ANALYSIS-IdP.testcase.md`](ANALYSIS-IdP/ANALYSIS-IdP.testcase.md) | テストの群（Issues・Basic・Extended・Fapi・OAuth21・Conformance）の役割、不具合の種類ごとの技法と判定の基準、適合性テストとの棲み分け、要求の一覧・function.md・configuration.md の各行を測るテストと、足りないテスト | #399 で作成。#469 で不具合の種類の軸に組み直した |
| [`ANALYSIS-IdP.requirement.md`](ANALYSIS-IdP/ANALYSIS-IdP.requirement.md) | 仕様（FAPI 2.0・CIBA・OIDC Core・SAML 2.0・PAR・DPoP・JARM・FAPI-CIBA・RFC 9700・RFC 9068）の MUST・SHALL を 1 行 1 要求で抜き出した一覧（ID `REQ-…`）と、それぞれを測るテスト（適合性テストのモジュール・E2E・単体テスト・測らない理由） | #469 で作成 |
| [`ANALYSIS-IdP.profile.md`](ANALYSIS-IdP/ANALYSIS-IdP.profile.md) | プロファイル（FAPI 1.0・FAPI 2.0・FAPI-CIBA）の要件が、**どの登録種別（`client_mode`）× どの口に掛かるか**の表と、それぞれを実装する場所・守るテスト。掛かっていないものは Issue の番号 | #496 で作成 |
| [`ANALYSIS-IdP.threat.md`](ANALYSIS-IdP/ANALYSIS-IdP.threat.md) | 仕様（RFC 9700 §4 など）が挙げる攻撃を 1 行 1 脅威で抜き出した一覧（ID `THR-…`）と、期待する対策（MUST・SHOULD・MAY の別）、それぞれを測るテスト・測らない理由。requirement.md に載らない SHOULD・MAY の対策と、ID 連携のクライアントの役も見る | #486 で作成 |
| [`ANALYSIS-IdP.cve.md`](ANALYSIS-IdP/ANALYSIS-IdP.cve.md) | **似た製品の過去の脆弱性（GitHub Advisory Database の advisory）を、1 行 1 advisory で MPAS の同じ口に当てた結果**（当たらない・守る・当たる）。守る型は threat.md の 10 節（`THR-CVE-…`）にし、測るテストを付ける | #597 で作成（SAML の実装を当てた） |
| [`ANALYSIS-IdP.practice.md`](ANALYSIS-IdP/ANALYSIS-IdP.practice.md) | **品質確保のプラクティスの一覧**（確かめ方の一覧。リリースの関門）。外の出典（Conformance Suite・RFC 9700・RFC 6819・OWASP ASVS 5.0.0・WSTG・NIST SP 800-63B-4・RFC 8725・研究・似た製品の advisory・テストの技法・静的と動的な検査・供給網・第三者の検査）を「出典 × 章」で 1 行にし（ID `PRC-…`）、どの一覧・テスト・CI で当てたかと、状態（当てた・一部・未・当てない・人が決める）を書く | #557 で作成 |
| [`ANALYSIS-IdP.implementation.md`](ANALYSIS-IdP/ANALYSIS-IdP.implementation.md) | 実装の「こうあるべき」（ファイルの配置・分割、コメント、net48 と net10.0 の非対称性、リテラル、ログとテスト）、今の形の計測、見つけた点、レビューの範囲（直すのは #294） | #399 で作成 |

- **コードのコメント・Issue・ほかの文書の「`ANALYSIS-IdP.md` の C-19」のような参照は、[`ANALYSIS-IdP.history.md`](ANALYSIS-IdP/ANALYSIS-IdP.history.md) の同じ ID を指す**（ID と見出しは変えていない）
- **本書と `ANALYSIS-IdP/` の下は公開ファイルである。** 未修正のセキュリティの弱点は書かない（[`../../AGENTS.md`](../../AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」）

ディレクトリ構成・ビルド手順・両系統の差は、各プロジェクトの分析を参照。

- [`CommonLibrary/ANALYSIS.md`](CommonLibrary/ANALYSIS.md) … **実装の実体**（両系統が使う）
- [`MultiPurposeAuthSiteCore/ANALYSIS.md`](MultiPurposeAuthSiteCore/ANALYSIS.md) … net10.0 版
- [`MultiPurposeAuthSite/ANALYSIS.md`](MultiPurposeAuthSite/ANALYSIS.md) … net48 版
