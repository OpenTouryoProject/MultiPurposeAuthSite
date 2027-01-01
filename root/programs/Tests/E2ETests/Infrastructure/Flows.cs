//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
#endregion

//**********************************************************************************
//* クラス名        ：Flows, KnownClients
//* クラス日本語名  ：よく使うフローの組み立て
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/08  玄人 幸道         新規（E2Eテスト基盤）
//*  2026/09/10  玄人 幸道         JWK Set の取得を追加（拡張仕様のテスト）
//*  2026/09/11  玄人 幸道         scope を登録した TestClient5 を追加（#198 の後半）
//*  2026/09/18  玄人 幸道         既定で無効な機能を Skip する口を追加（#220）
//*  2026/09/18  玄人 幸道         TestClient6 と、未登録なら Skip する口を追加（#221）
//*  2026/09/22  玄人 幸道         環境変数で差し込む TestClient4_2 と、その登録を引く口を追加（#224）
//*  2026/09/22  玄人 幸道         mTLS 用の TestClient2_2 / TestClient2_3 と、その Subject を追加（#226）
//*  2026/09/27  玄人 幸道         記号を含む client_secret の TestClient_2 / TestClient_3 を追加（#237）
//*  2026/09/27  玄人 幸道         post_logout_redirect_uri を登録した TestClient_4 を追加（#232）
//*  2026/09/30  玄人 幸道         subject_types=pairwise のクライアント（TestClient_5）を追加（#140 の段階 2）
//*  2026/10/01  玄人 幸道         既定の subject_types を測る TestClient_6 / TestClient_7 を追加（#151 の段階 4）
//*  2026/10/02  玄人 幸道         RS512 で署名する TestClient_8 を追加（#129 の段階 2）
//*  2026/10/03  玄人 幸道         TestClient_8に検証する側のalgの登録を相乗りさせた（#262）
//*  2026/10/03  玄人 幸道         差し込みを種データに寄せ、client_idを固定値にした（#264）
//*  2026/10/04  玄人 幸道         web_originsのTestClient_16を追加（#266）
//*  2026/10/04  玄人 幸道         2000文字を超える登録のTestClient_17を追加（#269）
//*  2026/10/06  玄人 幸道         require_pkceのTestClient_18を追加（#270）
//*  2026/10/06  玄人 幸道         prompt=noneを付けず、同意画面を通すようにした（#272 の段階 2）
//*  2026/10/07  玄人 幸道         SAML2用のTestClient_21/_22とACS URLを追加（#275）
//*  2026/10/19  玄人 幸道         private_key_jwtのTestClient_24を追加（#307 の段階 3）
//*  2026/10/21  玄人 幸道         Back-Channel Logout の TestClient_26 / _27 を追加（#310 の段階 2）
//*  2026/10/25  玄人 幸道         scope に auth を登録した TestClient_29 を追加（#294）
//*  2026/10/29  玄人 幸道         private_key_jwt の fapi_ciba の TestClient4_4 を追加（#294）
//*  2026/10/29  玄人 幸道         TestClient_30 〜 _34 を追加（#294）
//*  2026/10/30  玄人 幸道         認証デバイスのクライアントでトークンを取る RunAuthenticationDeviceFlowAsync を追加（#294）
//*  2026/10/31  玄人 幸道         ColonSecret の説明を、Basic を最初の「:」で分ける振る舞いに合わせた（Open棟梁 #643。#294）
//*  2026/10/31  玄人 幸道         「:」だけを含む秘密の TestClient_35（ColonOnlySecret）を追加（OpenTouryo#645 への備え。#294）
//*  2026/11/04  玄人 幸道         認証デバイスの Android / iOS 版（AuthenticationDevice）を足し、RunAuthenticationDeviceFlowAsync でクライアントを選べるようにした
//*  2026/11/04  玄人 幸道         クライアント名を改めた（TestClient1〜4・6。TestClient5 は種データの TestClient_36 へ移した）
//*  2026/11/07  玄人 幸道         FAPI1_PrivateKeyJwt_Client を足した（#341）
//*  2026/11/09  玄人 幸道         TestClient_37〜44 を追加（#346 の段階 2）
//*  2026/11/10  玄人 幸道         TestClient_45（fapi2。id_token_signed_response_alg=PS256）を追加（#355）
//*  2026/11/13  玄人 幸道         TestClient_46（authorization_signed_response_alg=PS256）を追加（#370）
//*  2026/11/15  玄人 幸道         TestClient4_5 を追加（#395）
//*  2026/11/17  玄人 幸道         fapi1 の認可要求に JARM（response_mode=jwt）を足す WithJarm を追加（#381）
//*  2026/11/17  玄人 幸道         TestClient_21 の説明を、鍵を持つ形に直した（#400）
//*  2026/11/17  玄人 幸道         鍵を登録していない SAML2 の SP（TestClient_23）を足した（#400）
//*  2026/11/19  玄人 幸道         TestClient4_6（鍵を jwks_uri だけで登録した fapi_ciba）を追加（#408）
//*  2026/11/24  玄人 幸道         TestClient_47（fapi2。client_secret_post）を追加（#424）
//*  2026/11/24  玄人 幸道         TestClient_48・_49（logo_uri・policy_uri・tos_uri）を追加（#427）
//*  2026/11/25  玄人 幸道         TestClient_50（post_logout_redirect_uri を 2 件）を追加（#426）
//*  2026/12/04  玄人 幸道         TestClient4_7（tls_client_auth の fapi_ciba）を追加（#461）
//*  2026/12/04  玄人 幸道         TestClient_51（ACS URL を 2 件登録した SAML2 の SP）を追加（#463）
//*  2026/12/06  玄人 幸道         http の redirect_uri を登録した TestClient_52・_53・_54 を追加（#478）
//*  2026/12/08  玄人 幸道         TestClient4_8（client_secret_basic の fapi_ciba）を追加し、TestClient4_5・4_6 を private_key_jwt にした（#501）
//*  2026/12/09  玄人 幸道         認可コードを PAR に預けてから取得する AuthorizeCodeViaParAsync を足した（fapi2 は PAR が必須になった。#497）
//*  2026/12/09  玄人 幸道         署名した Request Object を /ros に預けて認可コードを取る AuthorizeCodeViaRosAsync と、PAR に Request Object で預ける指定を足した（fapi1 は署名した Request Object が必須になった。#498）
//*  2026/12/15  玄人 幸道         TestClient_55（RSA の鍵の alg が PS256 の normal）を追加し、TestClient4_5 の写し元を FAPI2_Client にした（RFC 8725 §3.1。#552）
//*  2026/12/29  玄人 幸道         TestClient_56（ACS URL が擬似スキームの SAML2 の SP）を追加（#625）
//*  2027/01/01  玄人 幸道         pairwise の説明を、表で引く形にした（#646）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Tasks;

using Xunit;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// 構成ファイルに登録済みのクライアント。
    /// client_id は環境ごとに違う（CreateClientsIdentity.exe で生成する）ため、
    /// テストでは client_id を直書きせず client_name から引く。
    /// </summary>
    public static class KnownClients
    {
        /// <summary>redirect_uri が絶対URLで登録された、コンフィデンシャル クライアント</summary>
        public const string MvcSample = "MVC_Sample";

        /// <summary>自己テスト用（redirect_uri は test_self_code / test_self_token）</summary>
        public const string TestClient = "TestClient";

        /// <summary>FAPI1 用（`token_endpoint_auth_method` を明示していない。`client_secret` で種別の判定まで進む）</summary>
        public const string Fapi1Client = "FAPI1_Client";

        /// <summary>FAPI1 用（`token_endpoint_auth_method` = `private_key_jwt`。自己テストの FAPI1 のボタンが選ぶ。#341）</summary>
        public const string Fapi1PrivateKeyJwtClient = "FAPI1_PrivateKeyJwt_Client";

        /// <summary>FAPI2 用（Request Object を使う）</summary>
        public const string Fapi2Client = "FAPI2_Client";

        /// <summary>Device Authorization Grant 用（client_secret 無し ＝ パブリック）</summary>
        public const string DeviceClient = "Device_Client";

        /// <summary>CIBA 用</summary>
        public const string FapiCibaClient = "FAPI_CIBA_Client";

        /// <summary>
        /// 同梱の認証デバイス（web ビルド。パブリック クライアント ＋ PKCE）（#294）。
        /// **`/SetDeviceToken`・`/ciba_result`・`/2fa_result` は、このクライアントに発行したトークンだけを受ける**
        /// （`AuthenticationDeviceClientIds`）。
        /// </summary>
        public const string AuthenticationDeviceWeb = "AuthenticationDevice_Web";

        /// <summary>
        /// 同梱の認証デバイス（Android / iOS 版。パブリック クライアント ＋ PKCE）。
        /// **`redirect_uri` は Private-Use URI Scheme**（`com.opentouryo:/oauthredirect`）。
        /// **以前は `Native_Application`（FrontendTemplates の Flutter）と共用していた。**
        /// </summary>
        public const string AuthenticationDevice = "AuthenticationDevice";

        /// <summary>登録の scope で、要求してよいスコープを制限したクライアント（#198）</summary>
        /// <remarks>**構成ファイルには無い**（以前は雛形の TestClient5。種データに移した）。`Flows.InjectedRegistration` で引く。</remarks>
        public const string TestClient_36 = "TestClient_36";

        /// <summary>クライアント単位で PKCE を必須にしたクライアント（#221）</summary>
        public const string RequirePkceClient = "RequirePKCE_Client";

        /// <summary>
        /// FAPI_CIBA_Client（fapi_ciba）を写し、登録種別だけ normal にしたクライアント（#224）。
        /// **構成ファイルには無い。** test.ps1 -Launch が環境変数でサイトへ差し込む
        /// （Flows.InjectedRegistration で引く）。
        /// </summary>
        public const string TestClient4_2 = "TestClient4_2";

        /// <summary>
        /// FAPI_CIBA_Client（fapi_ciba）を写し、登録種別を既知でない値（fapi_1）にしたクライアント（#224 の段階 2）。
        /// **構成ファイルには無い。** TestClient4_2 と同じく test.ps1 -Launch が差し込む。
        /// </summary>
        public const string TestClient4_3 = "TestClient4_3";

        /// <summary>
        /// FAPI_CIBA_Client（fapi_ciba）を写し、**`token_endpoint_auth_method` を `private_key_jwt`** にしたクライアント（#294）。
        /// </summary>
        /// <remarks>
        /// **CIBA の `/ciba_authz` と `/token` を、`client_assertion` で通すことを測る**（`RT-294.43`）。
        /// **アサーションは ES256**（写し元の ECDSA の公開鍵で検証される）。
        /// **構成ファイルには無い。** 種データ（`TestClients`）で登録される。
        /// </remarks>
        public const string TestClient4_4 = "TestClient4_4";

        /// <summary>
        /// TestClient（normal。RSA と ECDSA の両方の公開鍵を持つ）を写し、**登録種別を fapi_ciba にした**クライアント（#395）。
        /// </summary>
        /// <remarks>
        /// **CIBA の署名した要求を PS256（RSA の鍵）で受けることを測る**（`RT-395.2`）。
        /// **`FAPI_CIBA_Client` は ECDSA の公開鍵しか持たない**ので、写し元を `FAPI2_Client`（RSA の鍵の JWK の alg が PS256。#552。以前は `TestClient`）にした。
        /// **`/ciba_authz` は秘密（Basic）で認証する**（写し元の秘密）。**構成ファイルには無い。** 種データ（`TestClients`）で登録される。
        /// </remarks>
        public const string TestClient4_5 = "TestClient4_5";

        /// <summary>
        /// TestClient を写し、**登録種別を fapi_ciba にし、鍵を `jwks_uri` だけで登録した**クライアント（#408）。
        /// </summary>
        /// <remarks>
        /// **CIBA の署名した要求を、`jwks_uri` の鍵で検証することを測る**（`RT-408.2`）。
        /// **`jwks_uri` は静的配信のコンテナの `rt408_2_ciba.json`**（鍵はテストが置く）。**列の鍵は持たない。**
        /// **`/ciba_authz` は秘密（Basic）で認証する**（写し元の秘密）。**構成ファイルには無い。** 種データ（`TestClients`）で登録される。
        /// </remarks>
        public const string TestClient4_6 = "TestClient4_6";

        /// <summary>
        /// FAPI_CIBA_Client（fapi_ciba）を写し、**`token_endpoint_auth_method` を `tls_client_auth`** にしたクライアント（#461）。
        /// </summary>
        /// <remarks>
        /// **`/ciba_authz` を、証明書（Subject は MtlsSubjectDn）で認証できることを測る**（`RT-461.2`）。
        /// **署名した要求は ES256**（写し元の ECDSA の公開鍵で検証される）。
        /// **構成ファイルには無い。** 種データ（`TestClients`）で登録される。
        /// </remarks>
        public const string TestClient4_7 = "TestClient4_7";

        /// <summary>
        /// FAPI_CIBA_Client（fapi_ciba）を写し、**`token_endpoint_auth_method` を `client_secret_basic`** にしたクライアント（#501）。
        /// </summary>
        /// <remarks>
        /// **fapi_ciba は MTLS か private_key_jwt に限る**ので、**秘密の認証を断ることを測る**（`RT-501.1`）。
        /// **構成ファイルには無い。** 種データ（`TestClients`）で登録される。
        /// </remarks>
        public const string TestClient4_8 = "TestClient4_8";

        /// <summary>
        /// FAPI2_Client（fapi2）を写し、tls_client_auth_subject_dn をテスト専用の値（MtlsSubjectDn）にしたクライアント（#226）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        public const string TestClient2_2 = "TestClient2_2";

        /// <summary>
        /// TestClient2_2 と同じ Subject で、登録種別を既知でない値（fapi_1）にしたクライアント（#226 / #224 の段階 2）。
        /// </summary>
        public const string TestClient2_3 = "TestClient2_3";

        /// <summary>
        /// TestClient（normal）を写し、client_secret を**記号を含む値**（SymbolSecret）にしたクライアント（#237）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        public const string TestClient_2 = "TestClient_2";

        /// <summary>
        /// TestClient（normal）を写し、client_secret を**「:」を含む値**（ColonSecret）にしたクライアント（#237）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        public const string TestClient_3 = "TestClient_3";

        /// <summary>
        /// TestClient（normal）を写し、**post_logout_redirect_uri を登録**したクライアント（#232）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        /// <remarks>
        /// 登録値は定数（test_self_logout）で、**サーバ側で URL に解決される**
        /// （サイトごとに URL が違うため。CmnEndpoints.GetRedirectUriFromConstr）。
        /// 解決後の URL は PostLogoutRedirectUri で引く。
        /// </remarks>
        public const string TestClient_4 = "TestClient_4";

        /// <summary>
        /// TestClient（normal）を写し、**backchannel_logout_uri を登録**したクライアント（#310 の段階 2）。
        /// **構成ファイルには無い。** サーバ側の種データ（TestClients）が作る。
        /// </summary>
        /// <remarks>
        /// 登録値は定数（test_self_bclogout）で、**サーバ側で URL に解決される**
        /// （**受け口はサイト自身の `/Account/BackChannelLogoutClient`**）。
        /// **`post_logout_redirect_uri` も登録してある**（test_self_logout）。
        /// </remarks>
        public const string TestClient_26 = "TestClient_26";

        /// <summary>
        /// TestClient（normal）を写し、**backchannel_logout_uri を登録**したが、
        /// **同意されない**クライアント（#310 の段階 2）。
        /// **構成ファイルには無い。** サーバ側の種データ（TestClients）が作る。
        /// </summary>
        /// <remarks>
        /// **このクライアントには「許可」を押さないこと。**
        /// **同意が記録されると、同意画面が出なくなり**（DB ストアでは次回の実行から）、
        /// **`RT-310.6`（トークンを発行していない相手には伝えない）が測れなくなる。**
        /// </remarks>
        public const string TestClient_27 = "TestClient_27";

        /// <summary>
        /// TestClient（normal）を写し、**frontchannel_logout_uri を登録**したクライアント（#310 の段階 3）。
        /// **構成ファイルには無い。** サーバ側の種データ（TestClients）が作る。
        /// </summary>
        /// <remarks>
        /// 登録値は定数（test_self_fclogout）で、**サーバ側で URL に解決される**
        /// （**受け口はサイト自身の `/Account/FrontChannelLogoutClient`**）。
        /// **`post_logout_redirect_uri` も登録してある**（画面の後に進む先を測るため）。
        ///
        /// **Back-Channel の TestClient_26 とは別である** —
        /// **こちらでログアウトすると、応答が `iframe` の画面（200）になる。**
        /// </remarks>
        public const string TestClient_28 = "TestClient_28";

        /// <summary>
        /// TestClient（normal）を写し、**subject_types を pairwise にした**クライアント（#140 の段階 2）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        /// <remarks>
        /// **sub が PPID（クライアントごとに違う値）になる。**
        /// **OP は発行した PPID を表に記録して引く**ので、`/userinfo` は従来どおりクレームを返せる（#646 からは戻せない HMAC）。
        /// 以前は戻せず、**`sub` だけを返していた**（#140 の段階 2 で直した）。
        /// </remarks>
        public const string TestClient_5 = "TestClient_5";

        /// <summary>
        /// TestClient（normal）を写しただけのクライアント（#151 の段階 4）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        /// <remarks>
        /// **subject_types を書いていない**ので、**既定（段階 4 から public）**になる。
        ///
        /// **新しい client_id であることに意味がある。**
        /// 発行済みの `sub` は対応表から返るので（段階 2）、
        /// **既に使った client_id では「既定が変わったこと」を測れない。**
        /// </remarks>
        public const string TestClient_6 = "TestClient_6";

        /// <summary>
        /// TestClient_6 と同じ（subject_types を書いていない）、別の client_id（#151 の段階 4）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        /// <remarks>
        /// **public は「RP が違っても同じ sub」**なので、**2 件ないと測れない**
        /// （pairwise との違いが、ここに出る）。
        /// </remarks>
        public const string TestClient_7 = "TestClient_7";

        /// <summary>
        /// TestClient（normal）を写し、**id_token_signed_response_alg を RS512**、
        /// **token_endpoint_auth_signing_alg を RS256** にしたクライアント
        /// （#129 の段階 2 / #262）。**構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        /// <remarks>
        /// **鍵は RS256 と同じ**（同じ RSA の証明書）。**ダイジェストだけが違う。**
        /// **kid も同じ**（RFC 7638 は鍵から作る）ので、**`jwkcerts` の同じ鍵で検証できる。**
        ///
        /// **2 つの登録は、別の向きを指している**（#262）。
        /// `id_token_signed_response_alg` は**発行する側**、
        /// `token_endpoint_auth_signing_alg` は**受ける側**なので、同居しても干渉しない
        /// （`RT-129.3` は authorization code で測るため、受ける側の絞り込みは効かない）。
        /// **写す元は RSA と ECDSA の公開鍵を両方登録している**ので、
        /// **絞らなければ、どちらの鍵でも `client_assertion` が通る**（`RT-129.1`）。
        /// **絞ると、`ES256` は通らない**（`RT-262.1`）。
        ///
        /// **専用のクライアントを足していないのは、net48 の制約のため。**
        /// net48 は一覧ごと 1 本の環境変数で受けるので、**件数に上限がある**
        /// （test.ps1 の差し込み一覧のコメント / 14_TESTING.md 1 節）。
        /// </remarks>
        public const string TestClient_8 = "TestClient_8";

        /// <summary>
        /// TestClient（normal）を写し、**id_token_signed_response_alg を ES384** にしたクライアント（#129 の段階 3）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        /// <remarks>
        /// **EC は曲線が alg に紐づく**（JWA : ES384 → P-384）ので、**RS とは違って鍵が分かれる。**
        /// **kid も曲線ごとに違う**ので、`jwkcerts` には P-256 / P-384 / P-521 の 3 本が載る。
        /// </remarks>
        public const string TestClient_9 = "TestClient_9";

        /// <summary>
        /// TestClient（normal）を写し、**id_token_signed_response_alg を ES512** にしたクライアント（#129 の段階 3）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        /// <remarks>**`ES512` の曲線は `P-521`**（512 ではない。JWA）。</remarks>
        public const string TestClient_10 = "TestClient_10";

        /// <summary>
        /// TestClient（normal）を写し、**id_token_signed_response_alg を PS256** にしたクライアント（#129 の段階 4）。
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </summary>
        /// <remarks>
        /// **RSASSA-PSS。鍵は `RS*` と同じ 1 本**で、**パディングだけが違う。**
        /// **`kid` も `RS256` と同じ**（RFC 7638 は kty / n / e から作る）。
        /// </remarks>
        public const string TestClient_11 = "TestClient_11";

        /// <summary>同 PS384（#129 の段階 4）</summary>
        public const string TestClient_12 = "TestClient_12";

        /// <summary>同 PS512（#129 の段階 4）</summary>
        public const string TestClient_13 = "TestClient_13";

        /// <summary>
        /// TestClient（normal）を写し、**redirect_uri_code を、このクライアント専用の URI** にした
        /// クライアント（C-10）。**構成ファイルには無い。** 種データが作る（#264）。
        /// </summary>
        /// <remarks>
        /// **以前は `CheckRedirectUri` に「この URL なら登録を確かめずに通す」分岐が在った**
        /// （`ANALYSIS-IdP.md` の C-10。管理画面の「トークンを取る」の折り返し先）。
        /// **その画面は廃止されたが、「例外は無い」ことは測り続ける**ので、
        /// **このクライアントにだけ登録された URI** を持たせてある。
        /// </remarks>
        public const string TestClient_15 = "TestClient_15";

        /// <summary>
        /// TestClient（normal）を写し、**`web_origins` を登録した public クライアント**（#266）。
        /// **構成ファイルには無い。** 種データが作る（#264）。
        /// </summary>
        /// <remarks>
        /// **`client_secret` を空にして public にしてある**（CORS は public クライアントだけに効く）。
        /// **`redirect_uri_code` には別のオリジン**（`https://notallowed.example/cb`）を入れてあり、
        /// **`web_origins`（`https://spa.example`）が勝つ**ことを `RT-266.1` で測る。
        /// </remarks>
        public const string TestClient_16 = "TestClient_16";

        /// <summary>
        /// TestClient（normal）を写し、**2000 文字を超える登録**にした public クライアント（#269）。
        /// **構成ファイルには無い。** 種データが作る（#264）。
        /// </summary>
        /// <remarks>
        /// **Oracle / PostgreSQL の `UnstructuredData` が 2000 文字だと保存できない。**
        /// **画面から入れられる範囲で作ってある**（各項目は `Const.MaxLengthOfUri` = 512 以内）。
        /// **保存できていれば、`web_origins` の先頭のオリジンで CORS が通る**（`RT-269.1`）。
        /// </remarks>
        public const string TestClient_17 = "TestClient_17";

        /// <summary>登録で require_pkce を立てたクライアント（#270）</summary>
        public const string TestClient_18 = "TestClient_18";

        /// <summary>同意を記録しないクライアント（#272 の段階 2）</summary>
        /// <remarks>**どのテストも「許可」を押さない。** 押すと記録が残る。</remarks>
        public const string TestClient_19 = "TestClient_19";

        /// <summary>同意の取り消しを測るクライアント（#272 の段階 2）</summary>
        public const string TestClient_20 = "TestClient_20";

        /// <summary>登録の scope に auth を明記したクライアント（#294）</summary>
        /// <remarks>**`auth` で同意画面を飛ばせるのは、登録に明記したクライアントだけ**である。</remarks>
        public const string TestClient_29 = "TestClient_29";

        /// <summary>SAML2 を測るクライアント（#275）</summary>
        /// <remarks>
        /// **`jwk_rsa_publickey` を持つ**（写す元が TestClient。#400）。**要求は `Saml2.SignedRequestQuery` で署名して送る。**
        /// **要求を自前で組み立てられる。**
        /// </remarks>
        public const string TestClient_21 = "TestClient_21";

        /// <summary>SAML2 の PPID を RP ごとに比べるための 2 つ目（#275）</summary>
        public const string TestClient_22 = "TestClient_22";

        /// <summary>鍵を登録していない SAML2 の SP（#400）</summary>
        /// <remarks>**`jwk_rsa_publickey` を持たない**（写す元が Device_Client）。**IdP がその要求を断ることを測る**（`RT-400.1`）。</remarks>
        public const string TestClient_23 = "TestClient_23";

        /// <summary>ACS URL を 2 件登録した SAML2 の SP（#463）</summary>
        /// <remarks>**`jwk_rsa_publickey` を持つ**（写す元が TestClient）。**1 件目は 512 文字を超える**（`Saml2AcsUrl51First`）。</remarks>
        public const string TestClient_51 = "TestClient_51";

        /// <summary>http の redirect_uri（ループバックでないものとループバック）を登録した fapi2 のクライアント（#478）</summary>
        public const string TestClient_52 = "TestClient_52";

        /// <summary>ループバックの http の redirect_uri を登録した fapi1 のクライアント（#478）</summary>
        public const string TestClient_53 = "TestClient_53";

        /// <summary>http の redirect_uri（ループバックでないものとループバック）を、code と token の両方に登録した normal のクライアント（#478）</summary>
        public const string TestClient_54 = "TestClient_54";

        /// <summary>FAPI2_Client を写し、登録種別を normal にしたクライアント（RSA の鍵の JWK の alg が PS256。#552）</summary>
        /// <remarks>
        /// **1 つの鍵は 1 つの alg でだけ使う**（RFC 8725 §3.1）ので、**FAPI でない登録が PS256 を受けることは、この登録で測る**（`TestClient` の鍵の alg は RS256）。
        /// **構成ファイルには無い。** 種データ（`TestClients`）で登録される。
        /// </remarks>
        public const string TestClient_55 = "TestClient_55";

        /// <summary>ACS URL が http・https でない（擬似スキームの）SAML2 の SP（#625）</summary>
        /// <remarks>**管理画面では登録できない値**を、種データ（`TestClients`）で入れてある。**IdP がこの SP に応答を返さないことを測る**（`RT-625.2`）。</remarks>
        public const string TestClient_56 = "TestClient_56";

        /// <summary>TestClient_52・_54 のループバックでない http の redirect_uri（#478）</summary>
        public const string HttpRedirectUri478 = "http://rp478.e2e.example/cb";

        /// <summary>TestClient_52・_53・_54 のループバックの http の redirect_uri（#478）</summary>
        public const string LoopbackRedirectUri478 = "http://127.0.0.1:12347/cb";

        /// <summary>
        /// TestClient（normal）を写し、**`token_endpoint_auth_method` を `private_key_jwt`**
        /// にしたクライアント（#307 の段階 3）。
        /// </summary>
        /// <remarks>
        /// **段階 3 で、登録された方法を認証で効かせるようにした**ので、
        /// **1 つのクライアントが「秘密でも鍵でも通る」ことはできない。**
        /// **`TestClient` は秘密で認証する**ため、**鍵で認証する分はこちらで測る。**
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </remarks>
        public const string TestClient_24 = "TestClient_24";

        /// <summary>
        /// TestClient（normal）を写し、**`token_endpoint_auth_signing_alg` を `RS256` に絞り、
        /// `token_endpoint_auth_method` を `private_key_jwt`** にしたクライアント（#307 の段階 3）。
        /// </summary>
        /// <remarks>
        /// **`RT-262.1` が使う。** **`TestClient_8` とは分けてある** —
        /// **`RT-129.3` があちらを `client_secret` で使う**ので、
        /// **「1 クライアントは 1 方法」と両立しない。**
        /// **構成ファイルには無い。** test.ps1 -Launch が差し込む。
        /// </remarks>
        public const string TestClient_25 = "TestClient_25";

        /// <summary>TestClient を写し、**`token_endpoint_auth_method` を `client_secret_basic` と明示**したクライアント（C-40。#294）</summary>
        public const string TestClient_30 = "TestClient_30";

        /// <summary>TestClient を写し、**`token_endpoint_auth_method` を `none`（パブリック）**にしたクライアント（C-40。#294）</summary>
        public const string TestClient_31 = "TestClient_31";

        /// <summary>FAPI2_Client（fapi2）を写し、**`private_key_jwt` で認証する**クライアント（N1。#294）</summary>
        public const string TestClient_32 = "TestClient_32";

        /// <summary>TestClient を写しただけのクライアント（S3。**同じ名前の利用者をテストが作る**。#294）</summary>
        public const string TestClient_33 = "TestClient_33";

        /// <summary>TestClient を写し、**grant_types を client_credentials だけ**にしたクライアント（implicit 無し。#294）</summary>
        public const string TestClient_34 = "TestClient_34";

        /// <summary>TestClient を写し、client_secret を**「:」だけを含む値**（ColonOnlySecret）にしたクライアント（RT-237.3。#294）</summary>
        public const string TestClient_35 = "TestClient_35";

        /// <summary>TestClient を写し、**PAR を必須**にしたクライアント（require_pushed_authorization_requests。RT-346.2）</summary>
        public const string TestClient_37 = "TestClient_37";

        /// <summary>TestClient を写し、**署名付きの Request Object を必須**にしたクライアント（RT-346.3）</summary>
        public const string TestClient_38 = "TestClient_38";

        /// <summary>TestClient を写し、**トークン要求に DPoP を必須**にしたクライアント（RT-346.4）</summary>
        public const string TestClient_39 = "TestClient_39";

        /// <summary>TestClient を写し、**トークン要求にクライアント証明書を必須**にしたクライアント（RT-346.5）</summary>
        public const string TestClient_40 = "TestClient_40";

        /// <summary>TestClient を写し、**device ＋ private_key_jwt** にしたクライアント（FA-3.2。#346）</summary>
        public const string TestClient_41 = "TestClient_41";

        /// <summary>TestClient を写し、**normal ＋ tls_client_auth** にしたクライアント（RT-346.7。#346）</summary>
        public const string TestClient_42 = "TestClient_42";

        /// <summary>TestClient を写し、**device ＋ 証明書を必須**にしたクライアント（RT-346.8。#346）</summary>
        public const string TestClient_43 = "TestClient_43";

        /// <summary>TestClient を写し、**device ＋ tls_client_auth** にしたクライアント（RT-346.12。#346）</summary>
        public const string TestClient_44 = "TestClient_44";

        /// <summary>FAPI2_Client（fapi2）を写し、**private_key_jwt ＋ id_token_signed_response_alg を PS256** にしたクライアント（RT-355.1。#355）</summary>
        public const string TestClient_45 = "TestClient_45";

        /// <summary>TestClient を写し、**authorization_signed_response_alg を PS256** にしたクライアント（RT-370.5。#370）</summary>
        public const string TestClient_46 = "TestClient_46";

        /// <summary>FAPI2_Client（fapi2）を写し、**client_secret_post で認証する**クライアント（RT-424.3。#424）</summary>
        public const string TestClient_47 = "TestClient_47";

        /// <summary>TestClient を写し、**logo_uri・policy_uri・tos_uri を https で登録した**クライアント（RT-427.1・.2。#427）</summary>
        public const string TestClient_48 = "TestClient_48";

        /// <summary>TestClient を写し、**https でない logo_uri・policy_uri・tos_uri を登録した**クライアント（RT-427.3。#427）</summary>
        public const string TestClient_49 = "TestClient_49";

        /// <summary>TestClient を写し、**post_logout_redirect_uri を 2 件登録した**クライアント（RT-426.1。#426）</summary>
        /// <remarks>
        /// **1 件目は 512 文字を超える URL**（`TestClient50FirstPostLogoutRedirectUri`）、**2 件目は記号（test_self_logout）**。
        /// </remarks>
        public const string TestClient_50 = "TestClient_50";

        /// <summary>TestClient_50 の 1 件目の post_logout_redirect_uri（512 文字を超える。#426）</summary>
        public static readonly string TestClient50FirstPostLogoutRedirectUri =
            "https://rp.e2e.example/logged_out?p=" + new string('x', 520);

        /// <summary>TestClient_21 に登録した ACS URL（#275。存在しない URL）</summary>
        public const string Saml2AcsUrl = "https://saml.e2e.example/acs";

        /// <summary>TestClient_22 に登録した ACS URL（#275）</summary>
        public const string Saml2AcsUrl2 = "https://saml.e2e.example/acs2";

        /// <summary>TestClient_51 の 1 件目（既定）の ACS URL（512 文字を超える。#463）</summary>
        public static readonly string Saml2AcsUrl51First =
            "https://saml.e2e.example/acs-a?p=" + new string('x', 520);

        /// <summary>TestClient_51 の 2 件目の ACS URL（#463）</summary>
        public const string Saml2AcsUrl51Second = "https://saml.e2e.example/acs-b";

        /// <summary>TestClient_17 の web_origins の先頭（#269）</summary>
        public const string LongRegistrationOrigin = "https://o001.example";

        /// <summary>TestClient_16 に登録した web_origins（#266）</summary>
        public const string WebOrigin = "https://spa.example";

        /// <summary>TestClient_16 の redirect_uri_code のオリジン（#266。許されない側）</summary>
        public const string NotAllowedOrigin = "https://notallowed.example";

        #region 種データで登録される client_id（#264）

        /// <summary>
        /// **種データ（`TestClients`）で登録されるクライアントの client_id**（#264）。
        /// </summary>
        /// <remarks>
        /// **以前は test.ps1 -Launch が環境変数で差し込み、client_id を `MPAS_<名前>` で渡していた。**
        /// **net48 版は一覧ごと 1 本の環境変数**なので**件数に上限があり**（#262 で踏んだ）、
        /// **利用者の登録（`saml2OAuth2Data`）に寄せた**（#264）。
        ///
        /// **user store は構成ファイルから読めない**ので、**client_id を固定値で持つ。**
        /// **サーバ側の `TestClients.Entries` と同じ値にすること。**
        /// 揃っていなければ「登録されていない」で落ちる。
        /// </remarks>
        private static readonly Dictionary<string, string> SeededClientIds
            = new Dictionary<string, string>()
            {
                { KnownClients.TestClient_2,  "e2e0tc02000000000000000000000000" },
                { KnownClients.TestClient_3,  "e2e0tc03000000000000000000000000" },
                { KnownClients.TestClient_4,  "e2e0tc04000000000000000000000000" },
                { KnownClients.TestClient_5,  "e2e0tc05000000000000000000000000" },
                { KnownClients.TestClient_6,  "e2e0tc06000000000000000000000000" },
                { KnownClients.TestClient_7,  "e2e0tc07000000000000000000000000" },
                { KnownClients.TestClient_16, "e2e0tc16000000000000000000000000" },
                { KnownClients.TestClient_17, "e2e0tc17000000000000000000000000" },
                { KnownClients.TestClient_18, "e2e0tc18000000000000000000000000" },
                { KnownClients.TestClient_19, "e2e0tc19000000000000000000000000" },
                { KnownClients.TestClient_20, "e2e0tc20000000000000000000000000" },
                { KnownClients.TestClient_29, "e2e0tc29000000000000000000000000" },
                { KnownClients.TestClient_21, "e2e0sa21000000000000000000000000" },
                { KnownClients.TestClient_22, "e2e0sa22000000000000000000000000" },
                { KnownClients.TestClient_23, "e2e0sa23000000000000000000000000" },
                { KnownClients.TestClient_51, "e2e0sa51000000000000000000000000" },
                { KnownClients.TestClient_15, "e2e0tc15000000000000000000000000" },
                { KnownClients.TestClient4_2, "e2e0tc42000000000000000000000000" },
                { KnownClients.TestClient4_3, "e2e0tc43000000000000000000000000" },
                { KnownClients.TestClient4_4, "e2e0tc44000000000000000000000000" },
                { KnownClients.TestClient4_5, "e2e0tc45000000000000000000000000" },
                { KnownClients.TestClient4_6, "e2e0tc46000000000000000000000000" },
                { KnownClients.TestClient4_7, "e2e0tc47000000000000000000000000" },
                { KnownClients.TestClient4_8, "e2e0tc48000000000000000000000000" },
                { KnownClients.TestClient2_2, "e2e0tc22000000000000000000000000" },
                { KnownClients.TestClient2_3, "e2e0tc23000000000000000000000000" },
                { KnownClients.TestClient_8,  "e2e0tc08000000000000000000000000" },
                { KnownClients.TestClient_24, "e2e0tc24000000000000000000000000" },
                { KnownClients.TestClient_25, "e2e0tc25000000000000000000000000" },
                { KnownClients.TestClient_26, "e2e0tc26000000000000000000000000" },
                { KnownClients.TestClient_27, "e2e0tc27000000000000000000000000" },
                { KnownClients.TestClient_28, "e2e0tc28000000000000000000000000" },
                { KnownClients.TestClient_9,  "e2e0tc09000000000000000000000000" },
                { KnownClients.TestClient_10, "e2e0tc10000000000000000000000000" },
                { KnownClients.TestClient_11, "e2e0tc11000000000000000000000000" },
                { KnownClients.TestClient_12, "e2e0tc12000000000000000000000000" },
                { KnownClients.TestClient_13, "e2e0tc13000000000000000000000000" },
                { KnownClients.TestClient_30, "e2e0tc30000000000000000000000000" },
                { KnownClients.TestClient_31, "e2e0tc31000000000000000000000000" },
                { KnownClients.TestClient_32, "e2e0tc32000000000000000000000000" },
                { KnownClients.TestClient_33, "e2e0tc33000000000000000000000000" },
                { KnownClients.TestClient_34, "e2e0tc34000000000000000000000000" },
                { KnownClients.TestClient_35, "e2e0tc35000000000000000000000000" },
                { KnownClients.TestClient_36, "e2e0tc36000000000000000000000000" },
                { KnownClients.TestClient_37, "e2e0tc37000000000000000000000000" },
                { KnownClients.TestClient_38, "e2e0tc38000000000000000000000000" },
                { KnownClients.TestClient_39, "e2e0tc39000000000000000000000000" },
                { KnownClients.TestClient_40, "e2e0tc40000000000000000000000000" },
                { KnownClients.TestClient_41, "e2e0tc41000000000000000000000000" },
                { KnownClients.TestClient_42, "e2e0tc42200000000000000000000000" },
                { KnownClients.TestClient_43, "e2e0tc43300000000000000000000000" },
                { KnownClients.TestClient_44, "e2e0tc44400000000000000000000000" },
                { KnownClients.TestClient_45, "e2e0tc45500000000000000000000000" },
                { KnownClients.TestClient_46, "e2e0tc46600000000000000000000000" },
                { KnownClients.TestClient_47, "e2e0tc47700000000000000000000000" },
                { KnownClients.TestClient_48, "e2e0tc48800000000000000000000000" },
                { KnownClients.TestClient_49, "e2e0tc49900000000000000000000000" },
                { KnownClients.TestClient_50, "e2e0tc50500000000000000000000000" },
                { KnownClients.TestClient_52, "e2e0tc52000000000000000000000000" },
                { KnownClients.TestClient_53, "e2e0tc53000000000000000000000000" },
                { KnownClients.TestClient_54, "e2e0tc54000000000000000000000000" },
                { KnownClients.TestClient_55, "e2e0tc55000000000000000000000000" },
                { KnownClients.TestClient_56, "e2e0sa56000000000000000000000000" }
            };

        /// <summary>種データで登録される client_id（無ければ null）（#264）</summary>
        /// <param name="clientName">クライアント名</param>
        /// <returns>client_id（種データに無ければ null）</returns>
        public static string SeededClientId(string clientName)
        {
            return KnownClients.SeededClientIds.TryGetValue(clientName ?? "", out string clientId)
                ? clientId : null;
        }

        #endregion

        /// <summary>
        /// TestClient_2 の client_secret（#237）。
        /// **test.ps1 の差し込みと同じ値にすること。**
        /// </summary>
        /// <remarks>
        /// **テスト専用の値**（差し込みで作るクライアントのもの）なので、ここに書いてよい。
        /// 「+」は form-urlencoded の復号で空白に変わるため、
        /// **符号化して送ったか否かで、受け側に届く値が変わる**（RFC 6749 §2.3.1）。
        /// 「/」「=」は、base64 の秘密によく現れる（符号化すると %2F / %3D）。
        /// </remarks>
        public const string SymbolSecret = "e2e+ab/cd=ef";

        /// <summary>
        /// TestClient_3 の client_secret（#237）。
        /// **test.ps1 の差し込みと同じ値にすること。**
        /// </summary>
        /// <remarks>
        /// **Open棟梁 は Basic を最初の「:」で分ける**（RFC 7617 §2。OpenTouryo#643）。
        /// **「+」も含む**ので、符号化しないと復号後の値（"e2e:ab cd"）では一致せず、
        /// **復号前の値での照合（OpenTouryo#634 の H-3）で通る。** この照合は 4.0 で既定ではやめる（OpenTouryo#645。RT-237.4）。
        /// </remarks>
        public const string ColonSecret = "e2e:ab+cd";

        /// <summary>
        /// TestClient_35 の client_secret（RT-237.3。#294）。
        /// **サーバ側の `TestClients.Entries` と同じ値にすること。**
        /// </summary>
        /// <remarks>
        /// **「:」だけを含む**（英数字と「:」）。符号化しない値は復号しても変わらないので、
        /// **復号前の値での照合に頼らず、「最初の「:」で分ける」だけを測れる**（4.0 でも変わらない）。
        /// </remarks>
        public const string ColonOnlySecret = "e2e:abcd";

        /// <summary>
        /// TestClient2_2 / TestClient2_3 の tls_client_auth_subject_dn（#226）。
        /// **test.ps1 の差し込みと同じ値にすること。** 雛形の FAPI1_Client / FAPI2_Client は同じ Subject を共有しているので使わない。
        /// </summary>
        public const string MtlsSubjectDn = "CN=mpas-e2e-mtls-client";

        /// <summary>
        /// TestClient_4 に登録された post_logout_redirect_uri の**解決後の値**（#232）。
        /// </summary>
        /// <param name="client">IdPClient（対象ごとに URL が違う）</param>
        /// <returns>ログアウト後に戻ってよい URL</returns>
        /// <remarks>
        /// **サーバ側の解決（test_self_logout → クライアント側の口 ＋ /Home/Index）と同じ値**を作る。
        /// ここを実装側のコードから引かないのは、テストをブラックボックスに保つため。
        ///
        /// **待ち受けている URL に合わせる**（構成ファイルの値は net48 / net10.0 で共通だが、
        /// test.ps1 が対象ごとに環境変数で上書きする）。Flows.ResolveRedirectUri に任せる。
        /// </remarks>
        public static string PostLogoutRedirectUri(IdPClient client)
        {
            return Flows.ResolveRedirectUri(client, "test_self_logout");
        }

        /// <summary>
        /// TestClient_28 に登録された frontchannel_logout_uri の**解決後の値**（#310 の段階 3）。
        /// </summary>
        /// <param name="client">IdPClient（対象ごとに URL が違う）</param>
        /// <returns>`iframe` で開かれる URL（`iss` と `sid` は付いていない）</returns>
        /// <remarks>
        /// **サーバ側の解決（test_self_fclogout → クライアント側の口 ＋
        /// /Account/FrontChannelLogoutClient）と同じ値**を作る。
        /// </remarks>
        public static string FrontChannelLogoutUri(IdPClient client)
        {
            return Flows.ResolveRedirectUri(client, "test_self_fclogout");
        }
    }

    /// <summary>クライアントの登録内容（テストから参照する分だけ）</summary>
    public sealed class ClientRegistration
    {
        /// <summary>client_id</summary>
        public string ClientId { get; set; }

        /// <summary>client_secret（出力しないこと）</summary>
        public string ClientSecret { get; set; }

        /// <summary>redirect_uri（response_type=code 用・解決済み）</summary>
        public string RedirectUri { get; set; }

        /// <summary>redirect_uri（response_type=token 用・解決済み）</summary>
        public string RedirectUriToken { get; set; }
    }

    /// <summary>よく使うフローの組み立て</summary>
    public static class Flows
    {
        /// <summary>client_name から登録内容を引く</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientName">client_name</param>
        /// <returns>ClientRegistration</returns>
        public static ClientRegistration Registration(IdPClient client, string clientName)
        {
            string clientId = client.Config.FindClientIdByName(clientName);

            if (string.IsNullOrEmpty(clientId))
            {
                throw new InvalidOperationException(
                    "client_name=" + clientName + " が構成ファイルに登録されていません: "
                    + client.Config.Path);
            }

            return new ClientRegistration()
            {
                ClientId = clientId,
                ClientSecret = client.Config.GetClientAttribute(clientId, "client_secret"),
                RedirectUri = ResolveRedirectUri(
                    client, client.Config.GetClientAttribute(clientId, "redirect_uri_code")),
                RedirectUriToken = ResolveRedirectUri(
                    client, client.Config.GetClientAttribute(clientId, "redirect_uri_token"))
            };
        }

        /// <summary>
        /// 登録された redirect_uri を、実際のURLに解決する。
        ///
        /// 自己テスト用のクライアントは、絶対URLではなく
        /// test_self_code / test_self_token という記号で登録されている。
        /// サーバは、これを構成ファイルの画面パスと突き合わせて実URLにする。
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="value">登録値</param>
        /// <returns>解決したURL</returns>
        public static string ResolveRedirectUri(IdPClient client, string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return value;
            }

            if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                return value;
            }

            // サーバ側（CmnEndpoints.GetRedirectUriFromConstr）は
            // OAuth2ClientEndpointsRootURI を使う。ここも合わせる。
            string root = client.Config.Get("OAuth2ClientEndpointsRootURI");

            if (string.IsNullOrEmpty(root))
            {
                return value;
            }

            root = root.TrimEnd('/');

            if (value == "test_self_code")
            {
                return client.ToLocalUrl(
                    root + client.Config.Get("OAuth2AuthorizationCodeGrantClient_Account"));
            }

            if (value == "test_self_token")
            {
                return client.ToLocalUrl(
                    root + client.Config.Get("OAuth2ImplicitGrantClient_Account"));
            }

            // ログアウト後の戻り先（#232）。サーバ側は「クライアント側の口 ＋ /Home/Index」。
            if (value == "test_self_logout")
            {
                return client.ToLocalUrl(root + "/Home/Index");
            }

            // **Front-Channel Logout の受け口**（#310 の段階 3）。
            //   サーバ側は「クライアント側の口 ＋ /Account/FrontChannelLogoutClient」。
            if (value == "test_self_fclogout")
            {
                return client.ToLocalUrl(root + "/Account/FrontChannelLogoutClient");
            }

            // test_self_saml やカスタム スキーム（myapp:/oauthredirect）は、そのまま。
            return value;
        }

        /// <summary>
        /// 先に同意を記録しておく（#272 の段階 2）。
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="registration">クライアント</param>
        /// <param name="scope">scope</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **`prompt=none` を自分で送るテストは、これを先に呼ぶ。**
        /// **記録が無いと `consent_required` になる**ので、
        /// **他のテストが先に同意を通していたかどうかに依存する**ことになる
        /// （**順序で結果が変わるテストは、落ちたときに原因に辿り着けない**）。
        ///
        /// **DB ストアでは記録が残る**ので、2 回目以降の実行では何も起きない。
        /// </remarks>
        public static async Task EnsureConsentAsync(
            IdPClient client, ClientRegistration registration, string scope = "openid email")
        {
            await Flows.AuthorizeCodeAsync(
                client, registration, scope, "state-consent", "nonce-consent",
                registration.RedirectUri);
        }

        /// <summary>認可要求の追加パラメタに、JARM（`response_mode=jwt`）を足す（#381）</summary>
        /// <param name="extra">追加パラメタ（null 可。書き換えない）</param>
        /// <returns>`response_mode=jwt` を足した写し</returns>
        /// <remarks>
        /// **fapi1 の登録は JARM の認可要求だけを受ける**（FAPI 1.0 Advanced §5.2.2 の 2。#381）。
        /// **応答の code・state・error は、`AuthZResponse.Unwrap()` で読む。**
        /// </remarks>
        public static Dictionary<string, string> WithJarm(IDictionary<string, string> extra = null)
        {
            Dictionary<string, string> ret = (extra == null)
                ? new Dictionary<string, string>() : new Dictionary<string, string>(extra);

            ret["response_mode"] = "jwt";

            return ret;
        }

        /// <summary>
        /// 認可コードを取得する（サインイン済みであること）。
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="registration">クライアント</param>
        /// <param name="scope">スコープ</param>
        /// <param name="state">state（null なら送らない）</param>
        /// <param name="nonce">nonce（null なら送らない）</param>
        /// <param name="redirectUri">redirect_uri（null なら送らない）</param>
        /// <param name="extra">追加パラメタ</param>
        /// <returns>AuthZResponse</returns>
        public static Task<AuthZResponse> AuthorizeCodeAsync(
            IdPClient client, ClientRegistration registration,
            string scope = "openid email", string state = "state1", string nonce = "nonce1",
            string redirectUri = null, IDictionary<string, string> extra = null)
        {
            Dictionary<string, string> q = new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", registration.ClientId },
                { "scope", scope },
                { "state", state },
                { "nonce", nonce },
                { "redirect_uri", redirectUri }

                // **prompt=none は付けない**（#272 の段階 2）。
                //   **以前は「同意画面を挟まない」ために付けていた**が、
                //   **同意を記録するようになった**ので、
                //   **記録が無いと consent_required になる。**
                //   代わりに、**同意画面が出たら「許可」まで進める。**
                //   **2 回目以降は記録が在るので出ない。**
            };

            if (extra != null)
            {
                foreach (KeyValuePair<string, string> p in extra)
                {
                    q[p.Key] = p.Value;
                }
            }

            return client.AuthorizeAndGrantAsync(q);
        }

        /// <summary>
        /// 認可コードを、PAR（RFC 9126）に預けてから取得する（サインイン済みであること。#497）。
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="registration">クライアント</param>
        /// <param name="assertionAlg">`private_key_jwt` で認証するなら、client_assertion の alg（`PS256`・`ES256`）。null なら付けない</param>
        /// <param name="certificate">`tls_client_auth` で認証するなら、クライアント証明書。null なら添えない</param>
        /// <param name="scope">スコープ</param>
        /// <param name="state">state（null なら送らない）</param>
        /// <param name="nonce">nonce（null なら送らない）</param>
        /// <param name="redirectUri">redirect_uri（null なら送らない）</param>
        /// <param name="extra">追加パラメタ</param>
        /// <param name="signedRequestObject">true なら、パラメタを Request Object（PS256）にして `request` で預ける（fapi1 の登録。#498）</param>
        /// <returns>AuthZResponse（PAR が断ったら、その error・error_description を入れたもの）</returns>
        /// <remarks>
        /// **fapi2 の登録は、PAR を使わない認可要求を断る**（FAPI 2.0 Security Profile §5.3.2.2 の 2・3。#497）。
        /// **送るパラメタは `AuthorizeCodeAsync` と同じ**で、それを PAR のフォームにし、得た `request_uri` で認可エンドポイントを呼ぶ。
        /// **`request_uri` は URL エンコードしない**（`RequestObjectBuilder.BuildAuthorizeUrlAsync` と同じ）。
        /// </remarks>
        public static async Task<AuthZResponse> AuthorizeCodeViaParAsync(
            IdPClient client, ClientRegistration registration,
            string assertionAlg = null, X509Certificate2 certificate = null,
            string scope = "openid email", string state = "state1", string nonce = "nonce1",
            string redirectUri = null, IDictionary<string, string> extra = null, bool signedRequestObject = false)
        {
            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", registration.ClientId },
                { "scope", scope },
                { "state", state },
                { "nonce", nonce },
                { "redirect_uri", redirectUri }
            };

            if (extra != null)
            {
                foreach (KeyValuePair<string, string> p in extra)
                {
                    form[p.Key] = p.Value;
                }
            }

            if (signedRequestObject)
            {
                //  **fapi1 の登録は、フォームだけの PAR を断る**（署名した Request Object が要る。FAPI 1.0 Advanced §5.2.2 の 1。#498）。
                //    **パラメタは Request Object の中だけに入れ、フォームには client_id とクライアント認証だけを残す**（RFC 9126 §3）。
                form = new Dictionary<string, string>()
                {
                    { "client_id", registration.ClientId },
                    { "request", await RequestObjectBuilder.CreateFapiAsync(client, registration.ClientId, Flows.ToObjects(form)) }
                };
            }

            if (!string.IsNullOrEmpty(assertionAlg))
            {
                form["client_assertion_type"] = IdPClient.JwtBearerClientAssertionType;
                form["client_assertion"] = client.ClientAssertion(registration.ClientId, assertionAlg);
            }

            JsonResponse pushed = (certificate != null)
                ? await client.PostWithCertificateAsync("/par", form, certificate)
                : await client.PostJsonAsync("/par", form);

            string requestUri = pushed.IsJson ? pushed.String("request_uri") : null;

            if (string.IsNullOrEmpty(requestUri))
            {
                return new AuthZResponse()
                {
                    StatusCode = pushed.StatusCode,
                    Parameters = new Dictionary<string, string>()
                    {
                        { "error", pushed.Error ?? "par_failed" },
                        { "error_description", "PAR : " + (pushed.ErrorDescription ?? pushed.ToString()) }
                    },
                    Body = pushed.ToString()
                };
            }

            return await client.AuthorizeAndGrantAsync(client.Target.Url(
                "/authorize?client_id=" + Uri.EscapeDataString(registration.ClientId) + "&request_uri=" + requestUri));
        }

        /// <summary>
        /// 認可コードを、署名した Request Object（PS256）を `/ros` に預けてから取得する（サインイン済みであること。#498）。
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="registration">クライアント（`jwk_rsa_publickey` を登録したもの）</param>
        /// <param name="scope">スコープ</param>
        /// <param name="state">state（null なら入れない）</param>
        /// <param name="nonce">nonce（null なら入れない）</param>
        /// <param name="redirectUri">redirect_uri（null なら入れない）</param>
        /// <param name="extra">追加パラメタ（値が null なら入れない）</param>
        /// <returns>AuthZResponse（`/ros` が預からなければ、error=ros_failed を入れたもの）</returns>
        /// <remarks>
        /// **fapi1 の登録は、署名した Request Object を伴わない認可要求を断る**（FAPI 1.0 Advanced §5.2.2 の 1。#498）。
        /// **送るパラメタは `AuthorizeCodeAsync` と同じ**で、それを Request Object の中に入れる。認可要求の URL は client_id と request_uri だけ。
        /// **PAR ではない**（`/ros` は独自の口。クライアント認証は無い）ので、PAR の要求だけに掛かる判定（fapi1 の S256 の PKCE など）は掛からない。
        /// </remarks>
        public static async Task<AuthZResponse> AuthorizeCodeViaRosAsync(
            IdPClient client, ClientRegistration registration,
            string scope = "openid email", string state = "state1", string nonce = "nonce1",
            string redirectUri = null, IDictionary<string, string> extra = null)
        {
            Dictionary<string, string> q = new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", registration.ClientId },
                { "scope", scope },
                { "state", state },
                { "nonce", nonce },
                { "redirect_uri", redirectUri }
            };

            if (extra != null)
            {
                foreach (KeyValuePair<string, string> p in extra)
                {
                    q[p.Key] = p.Value;
                }
            }

            string requestUri = await RequestObjectBuilder.RegisterAsync(client,
                await RequestObjectBuilder.CreateFapiAsync(client, registration.ClientId, Flows.ToObjects(q)));

            if (string.IsNullOrEmpty(requestUri))
            {
                return new AuthZResponse()
                {
                    Parameters = new Dictionary<string, string>()
                    {
                        { "error", "ros_failed" },
                        { "error_description", "/ros did not return request_uri" }
                    }
                };
            }

            //  **request_uri は URL エンコードしない**（`RequestObjectBuilder.BuildAuthorizeUrlAsync` と同じ）。
            return await client.AuthorizeAndGrantAsync(client.Target.Url(
                "/authorize?client_id=" + Uri.EscapeDataString(registration.ClientId) + "&request_uri=" + requestUri));
        }

        /// <summary>Request Object に入れるパラメタにする（値が null のものは入れない）</summary>
        /// <param name="parameters">パラメタ</param>
        /// <returns>Request Object の中身</returns>
        private static Dictionary<string, object> ToObjects(IDictionary<string, string> parameters)
        {
            Dictionary<string, object> ret = new Dictionary<string, object>();

            foreach (KeyValuePair<string, string> p in parameters)
            {
                if (p.Value != null)
                {
                    ret[p.Key] = p.Value;
                }
            }

            return ret;
        }

        /// <summary>
        /// 認可コードをトークンに交換する。
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="registration">クライアント</param>
        /// <param name="code">認可コード</param>
        /// <param name="redirectUri">redirect_uri（null なら送らない）</param>
        /// <param name="extra">追加パラメタ</param>
        /// <returns>JsonResponse</returns>
        public static Task<JsonResponse> ExchangeCodeAsync(
            IdPClient client, ClientRegistration registration,
            string code, string redirectUri = null, IDictionary<string, string> extra = null)
        {
            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "grant_type", "authorization_code" },
                { "code", code },
                { "client_id", registration.ClientId },
                { "client_secret", registration.ClientSecret },
                { "redirect_uri", redirectUri }
            };

            if (extra != null)
            {
                foreach (KeyValuePair<string, string> p in extra)
                {
                    form[p.Key] = p.Value;
                }
            }

            return client.TokenAsync(form);
        }

        /// <summary>
        /// 認可コード フローを最後まで通し、トークン応答を返す。
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientName">client_name</param>
        /// <param name="scope">スコープ</param>
        /// <param name="nonce">nonce（null なら送らない）</param>
        /// <returns>JsonResponse</returns>
        public static async Task<JsonResponse> RunAuthorizationCodeFlowAsync(
            IdPClient client, string clientName = KnownClients.MvcSample,
            string scope = "openid email", string nonce = "nonce1")
        {
            ClientRegistration registration = Registration(client, clientName);

            AuthZResponse authz = await AuthorizeCodeAsync(
                client, registration, scope, "state1", nonce, registration.RedirectUri);

            if (string.IsNullOrEmpty(authz.Code))
            {
                throw new InvalidOperationException(
                    "認可コードを取得できませんでした: " + authz.ToString());
            }

            return await ExchangeCodeAsync(client, registration, authz.Code, registration.RedirectUri);
        }

        /// <summary>RFC 7636 附録 B の code_verifier（認証デバイスの PKCE に使う）</summary>
        private const string PkceVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>RFC 7636 附録 B の code_challenge（SHA256(verifier) を BASE64URL したもの）</summary>
        private const string PkceChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>
        /// 認証デバイスのクライアント（既定は `AuthenticationDevice_Web`）で、認可コード フローを最後まで通す（#294）。
        /// </summary>
        /// <param name="client">IdPClient（サインイン済み）</param>
        /// <param name="scope">スコープ（認証デバイスと同じ `openid email`）</param>
        /// <param name="clientName">認証デバイスのクライアント（`AuthenticationDevice_Web` / `AuthenticationDevice`）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **認証デバイスの役をするテストは、これでトークンを取る。**
        /// **`/SetDeviceToken`・`/ciba_result`・`/2fa_result` は、認証デバイスのクライアントに発行したトークンだけを受ける**
        /// （#294。以前はどの RP のトークンでも通った）。
        /// **パブリック クライアントなので、client_secret ではなく PKCE（S256）で引き換える。**
        /// </remarks>
        public static async Task<JsonResponse> RunAuthenticationDeviceFlowAsync(
            IdPClient client, string scope = "openid email",
            string clientName = KnownClients.AuthenticationDeviceWeb)
        {
            ClientRegistration registration = Registration(client, clientName);

            AuthZResponse authz = await AuthorizeCodeAsync(
                client, registration, scope, "state1", "nonce1", registration.RedirectUri,
                new Dictionary<string, string>()
                {
                    { "code_challenge", Flows.PkceChallenge },
                    { "code_challenge_method", "S256" }
                });

            if (string.IsNullOrEmpty(authz.Code))
            {
                throw new InvalidOperationException(
                    "認可コードを取得できませんでした: " + authz.ToString());
            }

            return await client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "authorization_code" },
                { "code", authz.Code },
                { "client_id", registration.ClientId },
                { "code_verifier", Flows.PkceVerifier },
                { "redirect_uri", registration.RedirectUri }
            });
        }

        /// <summary>grant_type=refresh_token でトークンを取り直す</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="registration">認証に使うクライアント</param>
        /// <param name="refreshToken">refresh_token</param>
        /// <returns>JsonResponse</returns>
        public static Task<JsonResponse> RefreshAsync(
            IdPClient client, ClientRegistration registration, string refreshToken)
        {
            return client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "refresh_token" },
                { "refresh_token", refreshToken },
                { "client_id", registration.ClientId },
                { "client_secret", registration.ClientSecret }
            });
        }

        /// <summary>トークンを失効させる（POST /revoke）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="registration">認証に使うクライアント</param>
        /// <param name="token">失効させるトークン</param>
        /// <param name="tokenTypeHint">token_type_hint（null なら送らない）</param>
        /// <returns>JsonResponse</returns>
        public static Task<JsonResponse> RevokeAsync(
            IdPClient client, ClientRegistration registration, string token, string tokenTypeHint)
        {
            return client.RevokeAsync(new Dictionary<string, string>()
            {
                { "token", token },
                { "token_type_hint", tokenTypeHint },
                { "client_id", registration.ClientId },
                { "client_secret", registration.ClientSecret }
            });
        }

        /// <summary>トークンを問い合わせる（POST /introspect）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="registration">認証に使うクライアント（null なら認証しない）</param>
        /// <param name="token">問い合わせるトークン</param>
        /// <param name="tokenTypeHint">token_type_hint（null なら送らない）</param>
        /// <returns>JsonResponse</returns>
        public static Task<JsonResponse> IntrospectAsync(
            IdPClient client, ClientRegistration registration, string token, string tokenTypeHint)
        {
            return client.IntrospectAsync(new Dictionary<string, string>()
            {
                { "token", token },
                { "token_type_hint", tokenTypeHint },
                { "client_id", registration == null ? null : registration.ClientId },
                { "client_secret", registration == null ? null : registration.ClientSecret }
            });
        }

        /// <summary>
        /// Discovery の jwks_uri から JWK Set を取得する。
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <returns>JWK Set（keys 配列を持つ JSON）</returns>
        public static async Task<JsonElement> JwkSetAsync(IdPClient client)
        {
            JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");
            string jwksUri = discovery.String("jwks_uri");

            if (string.IsNullOrEmpty(jwksUri))
            {
                throw new InvalidOperationException(
                    "Discovery に jwks_uri がありません: " + discovery.ToString());
            }

            JsonResponse jwks = await client.GetJsonAsync(client.ToLocalUrl(jwksUri));

            if (!jwks.IsJson)
            {
                throw new InvalidOperationException(
                    "JWK Set を取得できませんでした: " + jwks.ToString());
            }

            return jwks.Json;
        }

        #region 既定で無効な機能の Skip（#220）

        /// <summary>
        /// discovery に広告されていない grant_type なら Skip する（#220）
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="grantType">grant_type</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **OAuth 2.1 に寄せて、Implicit / ROPC は雛形の既定で無効にした（#220）。**
        /// 有効にしている環境では従来どおり測り、無効な環境では Skip する。
        /// discovery は設定を反映するので、そこを見れば分かる。
        /// </remarks>
        public static async Task SkipIfGrantTypeNotSupportedAsync(IdPClient client, string grantType)
        {
            JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");

            Skip.IfNot(discovery.ArrayContains("grant_types_supported", grantType),
                "grant_type=" + grantType + " が無効です（#220 で既定を無効にした）。");
        }

        /// <summary>
        /// そのクライアントが構成ファイルに登録されていなければ Skip する（#221）
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientName">client_name</param>
        /// <remarks>
        /// **雛形に足したクライアントは、既存の環境の実設定には無い。**
        /// 実設定は各自のものなので、雛形を当て直すまでは登録されていない。
        /// その間は測れないので Skip する（**登録すれば、そのまま測れる**）。
        /// </remarks>
        public static void SkipIfClientNotRegistered(IdPClient client, string clientName)
        {
            Skip.If(string.IsNullOrEmpty(client.Config.FindClientIdByName(clientName)),
                "client_name=" + clientName + " が構成ファイルに登録されていません（#221 で雛形に追加）。");
        }

        /// <summary>
        /// test.ps1 が環境変数で差し込んだクライアントの登録内容を引く（#224）。差し込まれていなければ Skip する
        /// </summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientName">client_name（TestClient4_2 / TestClient4_3 / TestClient2_2 / TestClient2_3 / TestClient_2 / TestClient_3 / TestClient_4）</param>
        /// <returns>ClientRegistration（client_id と client_secret だけ）</returns>
        /// <remarks>
        /// **構成ファイルには無いクライアント**なので、Registration では引けない。
        /// 差し込むのは `test.ps1 -Launch` だけで、既に動いているサイトへ向けたときは Skip する。
        /// </remarks>
        public static ClientRegistration InjectedRegistration(IdPClient client, string clientName)
        {
            // test.ps1 -Launch が、起動したサイトに差し込んだ client_id を渡してくる（MPAS_<client_name の大文字>）。
            //   写す元 : TestClient4_x は FAPI_CIBA_Client、TestClient2_x は FAPI2_Client、TestClient_x は TestClient
            string sourceName = null;

            // **client_secret を差し替えたものは、写す元の秘密では認証できない**（#237）。
            string overriddenSecret = null;

            // **redirect_uri を差し替えたものも、写す元の値では通らない**（C-10）。
            string overriddenRedirectUri = null;

            if (clientName == KnownClients.TestClient4_2 || clientName == KnownClients.TestClient4_3
                || clientName == KnownClients.TestClient4_4 || clientName == KnownClients.TestClient4_7
                || clientName == KnownClients.TestClient4_8)
            {
                // TestClient4_4 は **`private_key_jwt` で認証する**（#294）。client_secret は写す元のまま（使わない）。
                // TestClient4_7 は **`tls_client_auth` で認証する**（#461）。同じく client_secret は使わない。
                // TestClient4_8 は **写す元の秘密で（`client_secret_basic`）認証する**（#501。断られることを測る）。
                sourceName = KnownClients.FapiCibaClient;
            }
            else if (clientName == KnownClients.TestClient2_2 || clientName == KnownClients.TestClient2_3
                || clientName == KnownClients.TestClient_52 || clientName == KnownClients.TestClient_53)
            {
                // TestClient_52・_53 は **http の redirect_uri を登録した**（#478）。折り返し先はテストが KnownClients の定数で渡す。
                sourceName = KnownClients.Fapi2Client;
            }
            else if (clientName == KnownClients.TestClient_2)
            {
                sourceName = KnownClients.TestClient;
                overriddenSecret = KnownClients.SymbolSecret;
            }
            else if (clientName == KnownClients.TestClient_3)
            {
                sourceName = KnownClients.TestClient;
                overriddenSecret = KnownClients.ColonSecret;
            }
            else if (clientName == KnownClients.TestClient_35)
            {
                // **「:」だけを含む秘密**（RT-237.3。#294）。
                sourceName = KnownClients.TestClient;
                overriddenSecret = KnownClients.ColonOnlySecret;
            }
            else if (clientName == KnownClients.TestClient_4)
            {
                // client_secret は写す元のまま（登録に足したのは post_logout_redirect_uri だけ）。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_26
                || clientName == KnownClients.TestClient_27
                || clientName == KnownClients.TestClient_28)
            {
                // **Back-Channel Logout の受け先を足しただけ**（#310 の段階 2）。
                //   client_secret は写す元のまま。
                //   **TestClient_27 には「許可」を押さない**（同意を記録しないため）。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_5)
            {
                // client_secret は写す元のまま（登録で変えたのは subject_types だけ）。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_6
                || clientName == KnownClients.TestClient_7)
            {
                // client_secret は写す元のまま（**写しただけ**。#151 の段階 4）。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_8
                || clientName == KnownClients.TestClient_9
                || clientName == KnownClients.TestClient_10
                || clientName == KnownClients.TestClient_11
                || clientName == KnownClients.TestClient_12
                || clientName == KnownClients.TestClient_13)
            {
                // client_secret は写す元のまま（登録で変えたのは alg だけ。#129 の段階 2〜4）。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_17)
            {
                // **2000 文字を超える登録**（#269）。**client_secret は空**（public）。
                sourceName = KnownClients.TestClient;
                overriddenSecret = "";
            }
            else if (clientName == KnownClients.TestClient_25)
            {
                // **alg を絞った `private_key_jwt` のクライアント**（#307 の段階 3）。
                //   **client_secret は写す元のまま**だが、**秘密では認証できない。**
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient4_6)
            {
                // **TestClient4_6 は、鍵を `jwks_uri` だけで登録した**（#408）。
                // **TestClient を写して fapi_ciba にした**（#395）。**`private_key_jwt` で認証する**（#501。以前は Basic）。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient4_5 || clientName == KnownClients.TestClient_55)
            {
                // **FAPI2_Client を写した**（RSA の鍵の JWK の alg が PS256。#552）。
                //   TestClient4_5 は fapi_ciba（#395。以前は TestClient を写していた）、TestClient_55 は normal。
                sourceName = KnownClients.Fapi2Client;
            }
            else if (clientName == KnownClients.TestClient_24)
            {
                // **`token_endpoint_auth_method` を `private_key_jwt` にした**（#307 の段階 3）。
                //   **client_secret は写す元のまま**だが、**秘密では認証できない**
                //   （**登録された方法でなければ通さない**）。**鍵は写す元と同じ。**
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_20)
            {
                // **同意の取り消しを測る**（#272 の段階 2）。写すだけ。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_19)
            {
                // **同意を記録しないクライアント**（#272 の段階 2）。写すだけ。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_30
                || clientName == KnownClients.TestClient_31
                || clientName == KnownClients.TestClient_33
                || clientName == KnownClients.TestClient_34)
            {
                // **写し元のまま**（変えたのは方法・grant_types だけ。#294）。
                //   TestClient_31（none）は、**秘密を持っていても、それでは認証できない。**
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_32
                || clientName == KnownClients.TestClient_45
                || clientName == KnownClients.TestClient_47)
            {
                // TestClient_45 は、**さらに id_token_signed_response_alg を PS256 にした**（#355）。
                // TestClient_47 は、**認証の方法を client_secret_post にした**（秘密は写し元のもの。#424）。
                // **fapi2 ＋ private_key_jwt**（#294）。鍵は写し元（FAPI2_Client）のもの。
                sourceName = KnownClients.Fapi2Client;
            }
            else if (clientName == KnownClients.TestClient_29)
            {
                // **登録の scope に `auth` を明記した**（#294）。client_secret は写す元のまま。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_37
                || clientName == KnownClients.TestClient_38
                || clientName == KnownClients.TestClient_39
                || clientName == KnownClients.TestClient_40
                || clientName == KnownClients.TestClient_41
                || clientName == KnownClients.TestClient_42
                || clientName == KnownClients.TestClient_43
                || clientName == KnownClients.TestClient_44
                || clientName == KnownClients.TestClient_46
                || clientName == KnownClients.TestClient_48
                || clientName == KnownClients.TestClient_49
                || clientName == KnownClients.TestClient_50
                || clientName == KnownClients.TestClient_54)
            {
                // TestClient_54 は **http の redirect_uri を登録した**（#478）。折り返し先はテストが KnownClients の定数で渡す。
                // TestClient_46 は、**JARM の署名 alg を PS256 にした**（#370）。
                // **プロファイルを強制する登録**（#346）。client_secret・折り返し先・鍵は写す元のまま。
                //   **TestClient_41 は private_key_jwt、TestClient_42 は tls_client_auth なので、秘密では認証できない。**
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_18)
            {
                // **登録で require_pkce を立てた**（#270）。client_secret は写す元のまま。
                sourceName = KnownClients.TestClient;
            }
            else if (clientName == KnownClients.TestClient_16)
            {
                // **web_origins を登録した public クライアント**（#266）。
                //   **client_secret は空**にしてある（CORS は public だけに効く）ので、
                //   写す元の秘密では認証できない。**このテストは CORS だけを測る。**
                sourceName = KnownClients.TestClient;
                overriddenSecret = "";
            }
            else if (clientName == KnownClients.TestClient_36)
            {
                // **登録の scope で制限した**（#198。以前は雛形の TestClient5）。
                //   client_secret は写す元のまま。**折り返し先は差し替えてある。**
                sourceName = KnownClients.TestClient;
                overriddenRedirectUri = "http://localhost:12346/";
            }
            else if (clientName == KnownClients.TestClient_15)
            {
                // **折り返し先だけを差し替えた**（C-10）。client_secret は写す元のまま。
                //   **このクライアントにだけ登録されている URI** であることが要点で、
                //   **実在の口である必要はない**（応答の Location を見るだけ）。
                sourceName = KnownClients.TestClient;
                overriddenRedirectUri = "https://rtc10.example/cb";
            }

            // **client_id は固定値**（#264）。
            //   **以前は test.ps1 -Launch が環境変数（`MPAS_<名前>`）で渡していた**が、
            //   **サーバ側の種データ（`TestClients`）に寄せた**ので、環境変数を使わない。
            //   **`-Launch` を付けずに、手で起動したサイトに対しても測れる**ようになった。
            string clientId = sourceName != null
                ? KnownClients.SeededClientId(clientName) : null;

            Skip.If(string.IsNullOrEmpty(clientId),
                "client_name=" + clientName + " の登録がありません"
                + "（種データは IsDebug ＋ TestUserPWD のときだけ作る。#264）。");

            // client_secret・redirect_uri・公開鍵は写す元と同じなので、構成ファイルの写す元から引ける。
            ClientRegistration source = Flows.Registration(client, sourceName);

            return new ClientRegistration()
            {
                ClientId = clientId,
                ClientSecret = overriddenSecret ?? source.ClientSecret,
                RedirectUri = overriddenRedirectUri ?? source.RedirectUri,
                RedirectUriToken = source.RedirectUriToken
            };
        }

        #endregion
    }
}
