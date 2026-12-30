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
//* クラス名        ：SelfTestClient
//* クラス日本語名  ：自己テストのクライアント側の組み立て
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/28  玄人 幸道         新規（#246 : 両アプリに二重だった組み立てを寄せた）
//*  2026/09/28  玄人 幸道         CIBA の通しを寄せ、判定とポーリングを直した（#246 の 3-a / 3-b）
//*  2026/10/07  玄人 幸道         SAML2 の応答に Audience / Recipient / InResponseTo / RelayState の照合を足した（#276）
//*  2026/10/31  玄人 幸道         Device AuthZ の間隔を、設定値より短くしない（画面から来る値なので。#294）
//*  2026/10/31  玄人 幸道         ポーリングで、待ち時間の上限を越えて待たない（#294）
//*  2026/10/31  玄人 幸道         Extensions/Sts から Util/Test へ移した（配置の見直し。#294）
//*  2026/11/01  玄人 幸道         WebAPI の呼び出しを SelfTestWebApi に付け替えた（#321）
//*  2026/11/01  玄人 幸道         fapi2 の登録の client_assertion は、aud を issuer にした（#323）
//*  2026/11/06  玄人 幸道         Request Object の aud を issuer にし、exp・nbf を入れる。aud を渡す版の Verify・VerifyCiba で自己検証する（#336）
//*  2026/11/06  玄人 幸道         /ros・/par の URL と、SAML2 の応答を検証する証明書を、サーバの値で読む（OpenTouryo#666。#339）
//*  2026/11/08  玄人 幸道         Request Object を Open棟梁 の版（有効期間と code_challenge を受ける。OpenTouryo#675）で作り、自前の署名し直しをやめた（#345）
//*  2026/11/08  玄人 幸道         トークン エンドポイント系の認証を、登録の token_endpoint_auth_method で決める（PAR も。OpenTouryo#676。#345）
//*  2026/11/13  玄人 幸道         Request Object を PS256 で署名する（FAPI の登録は RS256 の Request Object を断るようになった。#370）
//*  2026/11/15  玄人 幸道         FAPI の登録の client_assertion を PS256 で署名する（#395）
//*  2026/11/17  玄人 幸道         client_assertion の aud を、登録によらず issuer にした（RFC 10070 §4。#398）
//*  2026/11/17  玄人 幸道         自己テストの SP 役は、Audience を自分の entityID と照合する（OpenTouryo#693 の版。#389）
//*  2026/11/20  玄人 幸道         Request Object・client_assertion を、署名の alg を受ける版（OpenTouryo#709）で作り、PS256 への署名し直しをやめた（#412）
//*  2026/12/08  玄人 幸道         EC の鍵だけを登録したクライアントの client_assertion を ES256 で作り、CIBA の開始・ポーリングを登録の方法で認証する（#501）
//*  2026/12/09  玄人 幸道         /ros に預ける Request Object の scope を選べるようにした（FAPI1 のボタンが /ros を使う。#498）
//*  2026/12/15  玄人 幸道         自己テストの Request Object を、FAPI でない登録では RS256 で署名するようにした（サーバが 1 つの鍵を 1 つの alg でだけ使う。RFC 8725 §3.1。#552）
//*  2026/12/30  玄人 幸道         JWT Bearer グラントの assertion の寿命（JwtBearerAssertionLifetime。5 分）を足した（#626）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.SamlProviders;
using MultiPurposeAuthSite.TokenProviders;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Xml;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.FastReflection;
using Touryo.Infrastructure.Public.Security;
using Touryo.Infrastructure.Public.Security.Jwt;
using Touryo.Infrastructure.Public.Security.Pwd;
using Touryo.Infrastructure.Public.Str;
using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Util.Sts;

/// <summary>MultiPurposeAuthSite.Extensions.Sts</summary>
namespace MultiPurposeAuthSite.Util.Test
{
    /// <summary>
    /// 自己テスト（この実装が兼ねているクライアント）の**組み立て**を受け持つ（#246）。
    /// </summary>
    /// <remarks>
    /// **なぜ SelfTestWebApi と分けるか。**
    /// `SelfTestWebApi` は「**WebAPI 呼び出し ＋ コンテナ化の URL 変換**」を受け持つ
    /// （全メソッドが `GetContainerizatedAuthZServerUri` を通す）。
    /// こちらは「**鍵を読み、JWT（Request Object / client_assertion）を作る**」側で、関心が別。
    ///
    /// **両アプリ（net48 / net10.0）の `HomeController` に、ほぼ同文で二重に在ったもの**を寄せた。
    /// 自己テストのパターンを増やすたびに二重が増える状態だったため（#246）。
    ///
    /// **HTTP はここでは行わず、`SelfTestWebApi` に委ねる**（#321 で `Helper` から移した）。
    /// 預ける系（`/ros` / `/par`）だけは「組み立て → 預ける → 応答を解く」までを 1 つにしている
    /// （呼び出し側が毎回同じ 3 手順を書いていたため）。
    ///
    /// **この実装自身のクライアントとしての振る舞いなので、IdP の処理からは呼ばない。**
    /// </remarks>
    public static class SelfTestClient
    {
        #region 鍵

        /// <summary>RSA の秘密鍵（クライアントのもの）を読む</summary>
        /// <returns>RSAParameters（秘密鍵を含む）</returns>
        private static RSAParameters RsaPrivateKey()
        {
            DigitalSignX509 dsX509 = new DigitalSignX509(
                CmnClientParams.RsaPfxFilePath,
                CmnClientParams.RsaPfxPassword,
                HashAlgorithmName.SHA256);

            return ((RSA)dsX509.AsymmetricAlgorithm).ExportParameters(true);
        }

        /// <summary>ECDSA の公開鍵（クライアントのもの）を読む</summary>
        /// <returns>ECParameters（公開鍵のみ）</returns>
        private static ECParameters EcdsaPublicKey()
        {
            DigitalSignECDsaX509 dsX509 = new DigitalSignECDsaX509(
                CmnClientParams.EcdsaPfxFilePath,
                CmnClientParams.EcdsaPfxPassword,
                HashAlgorithmName.SHA256);

            return ((ECDsa)dsX509.AsymmetricAlgorithm).ExportParameters(false);
        }

        #endregion

        #region client_assertion

        /// <summary>自己テストの JWT Bearer グラントの assertion の寿命（#626）</summary>
        /// <remarks>
        /// **サーバは、寿命が 60 分を超える assertion を断る**（`CmnEndpoints.IsWithinAssertionLifetime`）。
        /// **以前はアクセス トークンの寿命（`OAuth2AccessTokenExpireTimeSpanFromMinutes`。既定 360 分）で作っていた。**
        /// </remarks>
        public static readonly TimeSpan JwtBearerAssertionLifetime = TimeSpan.FromMinutes(5);

        /// <summary>client_assertion（private_key_jwt）を作る</summary>
        /// <param name="clientId">client_id（iss に入る）</param>
        /// <param name="lifetime">有効期間</param>
        /// <param name="scopes">scope（サーバは見ないが、従来と同じ値を入れる）</param>
        /// <returns>署名付き JWT</returns>
        /// <remarks>
        /// **`aud` は issuer**（RFC 10070 §4。クライアント認証の JWT は issuer を唯一の audience にする。#398）。
        /// **以前は fapi2 の登録だけ issuer で、ほかはトークン エンドポイントだった**（#323）。**サーバが issuer だけを受けるようになった**ので揃えた。
        /// **JWT Bearer グラントの assertion にも使う**（自己テストの JWT Bearer Token Flow）。グラントは issuer もトークン エンドポイントも受ける（RFC 10070 §4 の 1）。
        ///
        /// **FAPI の登録は、PS256 で署名する**（#395）。**サーバは FAPI の登録の RS256 のアサーションを断る**
        /// （FAPI 1.0 Advanced §8.6、FAPI 2.0 Security Profile §5.4.1）。
        /// **Open棟梁 の `JwtAssertion.CreateByRsa` の、署名の alg を受ける版で作る**（OpenTouryo#709。#412）。
        /// **以前は RS256 で作ってから、同じ RSA の鍵で PS256 に署名し直していた**（#395）。
        /// **FAPI でない登録は RS256 のまま**（`token_endpoint_auth_signing_alg` に RS256 を登録したクライアントでも通るように）。
        /// </remarks>
        public static string CreateClientAssertion(string clientId, TimeSpan lifetime, string scopes)
        {
            //  **RSA の鍵を登録せず、EC の鍵だけを登録したクライアント（`FAPI_CIBA_Client`）は、ES256 で署名する**（#501）。
            //    **fapi_ciba の登録は、クライアント認証を MTLS か private_key_jwt に限る**（FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14）。
            //    **鍵は CIBA の認証要求に署名するものと同じ**（`CreateCibaRequestObject`）。
            if (string.IsNullOrEmpty(Helper.GetInstance().GetJwkRsaPublickey(clientId))
                && !string.IsNullOrEmpty(Helper.GetInstance().GetJwkECDsaPublickey(clientId)))
            {
                return JwtAssertion.CreateByECDsa(
                    clientId, CmnServerParams.IssuerId, lifetime, scopes,
                    CmnClientParams.EcdsaPfxFilePath, CmnClientParams.EcdsaPfxPassword);
            }

            string alg = Helper.GetInstance().IsFapiClient(clientId) ? JwtConst.PS256 : JwtConst.RS256;

            return JwtAssertion.CreateByRsa(
                clientId, CmnServerParams.IssuerId, lifetime, scopes, SelfTestClient.RsaPrivateKey(), alg);
        }

        #endregion

        #region クライアント認証（トークン エンドポイント系・PAR）

        /// <summary>送るクライアント認証（方法と、その方法で送る値）</summary>
        public class ClientCredential
        {
            /// <summary>方法</summary>
            public OAuth2AndOIDCEnum.AuthMethods AuthMethod { get; set; }

            /// <summary>client_id</summary>
            public string ClientId { get; set; }

            /// <summary>client_secret（client_secret_basic・client_secret_post のときだけ）</summary>
            public string ClientSecret { get; set; }

            /// <summary>client_assertion（private_key_jwt のときだけ）</summary>
            public string ClientAssertion { get; set; }
        }

        /// <summary>登録の token_endpoint_auth_method から、送るクライアント認証を決める（#345）</summary>
        /// <param name="clientId">client_id</param>
        /// <param name="whenNotExplicit">登録が方法を明示していない（または送れない値の）ときに使う方法</param>
        /// <param name="scopes">client_assertion の scope（private_key_jwt のときだけ使う）</param>
        /// <returns>送るクライアント認証</returns>
        /// <remarks>
        /// **サーバは、登録が明示した方法でしか通さない**（#307 の段階 3。`CmnEndpoints.AllowsAuthMethod`）。
        /// **クライアントも、それに合わせて送る。** 以前は経路ごとに方法を決め打ちしていたので、
        /// **FAPI の登録で、結果の画面の更新・取り消し・照会（秘密を Basic で送っていた）が断られていた。**
        ///
        /// | 登録 | 送るもの |
        /// |---|---|
        /// | `client_secret_basic`・`client_secret_post` | 登録の秘密（Basic ヘッダ・フォーム） |
        /// | `private_key_jwt` | `client_assertion`（`CreateClientAssertion`） |
        /// | `tls_client_auth` | `client_id` だけ（**証明書は `OAuth2AndOIDCClient.HttpClient` が載せる**。`SpRp_ClientCertPfxFilePath`） |
        /// | 空・上記以外 | `whenNotExplicit` の方法 |
        ///
        /// **送るのは Open棟梁 の `SetClientAuthentication` を通る口**（OpenTouryo#676）。
        /// </remarks>
        public static ClientCredential CredentialOf(
            string clientId, OAuth2AndOIDCEnum.AuthMethods whenNotExplicit, string scopes)
        {
            OAuth2AndOIDCEnum.AuthMethods authMethod = whenNotExplicit;

            string registered = Helper.GetInstance().GetTokenEndpointAuthMethod(clientId);

            foreach (OAuth2AndOIDCEnum.AuthMethods candidate in new OAuth2AndOIDCEnum.AuthMethods[]
            {
                OAuth2AndOIDCEnum.AuthMethods.client_secret_basic,
                OAuth2AndOIDCEnum.AuthMethods.client_secret_post,
                OAuth2AndOIDCEnum.AuthMethods.private_key_jwt,
                OAuth2AndOIDCEnum.AuthMethods.tls_client_auth
            })
            {
                if (registered == candidate.ToStringByEmit())
                {
                    authMethod = candidate;
                    break;
                }
            }

            ClientCredential ret = new ClientCredential()
            {
                AuthMethod = authMethod,
                ClientId = clientId,
                ClientSecret = null,
                ClientAssertion = null
            };

            if (authMethod == OAuth2AndOIDCEnum.AuthMethods.private_key_jwt)
            {
                ret.ClientAssertion = SelfTestClient.CreateClientAssertion(
                    clientId, new TimeSpan(0, 0, 30), scopes);
            }
            else if (authMethod == OAuth2AndOIDCEnum.AuthMethods.client_secret_basic
                || authMethod == OAuth2AndOIDCEnum.AuthMethods.client_secret_post)
            {
                ret.ClientSecret = Helper.GetInstance().GetClientSecret(clientId);
            }

            return ret;
        }

        #endregion

        #region Request Object

        /// <summary>Request Object の有効期間（秒）。FAPI の上限（60 分）より短くする（#336）</summary>
        private const long RequestObjectLifetimeSeconds = 10 * 60;

        /// <summary>認可リクエストの Request Object（FAPI の登録は PS256、ほかは RS256）を作る</summary>
        /// <param name="clientId">client_id（iss に入る）</param>
        /// <param name="responseType">response_type</param>
        /// <param name="responseMode">response_mode</param>
        /// <param name="redirectUri">redirect_uri（明示しないときは空）</param>
        /// <param name="scopes">scope</param>
        /// <param name="state">state</param>
        /// <param name="nonce">nonce</param>
        /// <param name="claims">claims（null なら空で作る）</param>
        /// <param name="codeChallenge">code_challenge（S256。空なら PKCE のクレームを入れない。#345）</param>
        /// <returns>署名付き JWT（自己検証に失敗したら空）</returns>
        /// <remarks>
        /// **作った後に自分で検証する**（従来の「検証テスト」をここに入れた）。
        /// 失敗したら空を返すので、呼び出し側は預けずに済む。
        ///
        /// **`claims` に null を渡してはならない。** `RequestObject.Create` は
        /// null チェックをせずに参照する（`ClaimsInRO` 側は各引数の null を受ける）。
        /// このため、null のときは空の `ClaimsInRO` を渡す。
        ///
        /// **`aud` は issuer**（RFC 9101 §4、FAPI 2.0 Message Signing §5.3.1-2。#336）。
        /// **以前は預け先のエンドポイントの URL だった**（`RequestObject.Create` のコメントのとおり）。
        /// `/ros` と PAR が aud を issuer と照合するようになったので、それでは通らない。
        ///
        /// **`exp`・`nbf`（と `iat`）は、Open棟梁 の `RequestObject.Create`（有効期間を受ける版）が入れる**
        /// （OpenTouryo#660・#675。#345）。FAPI は両方を必須にしている（FAPI 2.0 Message Signing §5.3.1-3・4）。
        /// **以前は `exp`・`nbf` を入れない版で作り、足して自前で署名し直していた**（#336）。
        ///
        /// **`code_challenge` を渡すと、`code_challenge_method` = `S256` と一緒に Request Object に入る**
        /// （RFC 9101 §4、RFC 7636 §4.3。#345）。**FAPI 2.0 は PAR と S256 の PKCE を求める**
        /// （FAPI 2.0 Security Profile §5.3.3.2）。FAPI1 のボタンは空で呼ぶ（PKCE のクレームは入らない）。
        ///
        /// **署名は PS256**（#370）。**FAPI の登録は RS256 の Request Object を断る**（FAPI 1.0 Advanced §8.6、
        /// FAPI 2.0 Security Profile §5.4.1）。**このクライアントのボタンは、どれも FAPI の登録で預ける。**
        /// **Open棟梁 の `RequestObject.Create` の、署名の alg を受ける版で作る**（OpenTouryo#709。#412）。
        /// **以前は RS256 で作ってから、同じ RSA の鍵で PS256 に署名し直していた**（#370）。
        /// **FAPI でない登録は RS256 で署名する**（`CreateClientAssertion` と同じ。#552）。
        /// **サーバは 1 つの鍵を 1 つの alg でだけ使う**（RFC 8725 §3.1）ので、JWK の alg が RS256 の鍵（`TestClient`）の PS256 は断られる。
        /// </remarks>
        public static string CreateRequestObject(
            string clientId, string responseType, string responseMode,
            string redirectUri, string scopes, string state, string nonce, ClaimsInRO claims,
            string codeChallenge)
        {
            RSAParameters rsa = SelfTestClient.RsaPrivateKey();
            string alg = Helper.GetInstance().IsFapiClient(clientId) ? JwtConst.PS256 : JwtConst.RS256;

            //  **code_challenge_method は空で渡す**（Open棟梁 が S256 を入れる。code_challenge が空なら、どちらも入らない）。
            string requestObject = RequestObject.Create(
                clientId, CmnServerParams.IssuerId, responseType, responseMode,
                redirectUri, scopes, state, nonce,
                "600", "", "",
                claims ?? new ClaimsInRO(null, null, null),
                codeChallenge ?? "", "",
                TimeSpan.FromSeconds(SelfTestClient.RequestObjectLifetimeSeconds),
                rsa, alg);

            // 検証テスト（作ったものを、自分の公開鍵で、期待する aud で検証できるか）
            JWS verifier = JwsFactory.CreateFromRsaParameters(alg, new RSAParameters()
            {
                Modulus = rsa.Modulus,
                Exponent = rsa.Exponent
            });

            if (!RequestObject.Verify(requestObject, CmnServerParams.IssuerId, out string _, verifier))
            {
                return "";
            }

            return requestObject;
        }

        /// <summary>CIBA の認証要求（ES256）を作る</summary>
        /// <param name="clientId">client_id（iss に入る）</param>
        /// <param name="scopes">scope</param>
        /// <param name="loginHint">login_hint（プッシュ通知の宛先になる利用者）</param>
        /// <param name="clientNotificationToken">client_notification_token</param>
        /// <param name="bindingMessage">binding_message</param>
        /// <returns>署名付き JWT（自己検証に失敗したら空）</returns>
        /// <remarks>
        /// **`aud` は OP の Issuer Identifier**（CIBA Core §7.1.1。#234 の段階 1）。
        /// エンドポイントの URL ではない。
        /// </remarks>
        public static string CreateCibaRequestObject(
            string clientId, string scopes, string loginHint,
            string clientNotificationToken, string bindingMessage)
        {
            string requestObject = RequestObject.CreateCiba(
                clientId, CmnServerParams.IssuerId,
                DateTimeOffset.Now.AddMinutes(10).ToUnixTimeSeconds().ToString(),
                DateTimeOffset.Now.ToUnixTimeSeconds().ToString(),
                scopes, clientNotificationToken, bindingMessage, "", "",
                loginHint,
                null, // request_context や intent などを格納した Dictionary（無し）
                CmnClientParams.EcdsaPfxFilePath, CmnClientParams.EcdsaPfxPassword);

            // 検証テスト
            if (!RequestObject.VerifyCiba(requestObject, CmnServerParams.IssuerId, out string _, SelfTestClient.EcdsaPublicKey()))
            {
                return "";
            }

            return requestObject;
        }

        /// <summary>client_notification_token を作る（CIBA）</summary>
        /// <returns>ランダムな文字列</returns>
        public static string CreateClientNotificationToken()
        {
            return CustomEncode.ToBase64UrlString(GetPassword.RandomByte(160));
        }

        /// <summary>自己テストが使う claims（従来と同じ内容）</summary>
        /// <returns>ClaimsInRO</returns>
        /// <remarks>
        /// **もとは HomeController に直接書かれていた**（#246 で寄せた）。
        /// `userinfo` に picture、`id_token` に hoge と acr（LoA1 / LoA2）を要求する。
        /// **何を要求したかを画面で見るためのもの**で、値そのものに意味は無い。
        /// </remarks>
        public static ClaimsInRO SampleClaims()
        {
            return new ClaimsInRO(
                // userinfo > claims
                new Dictionary<string, object>()
                {
                    { "picture", new { essential = true } }
                },
                // id_token > claims
                new Dictionary<string, object>()
                {
                    { "hoge", new { essential = true } }
                },
                // id_token > acr
                new
                {
                    essential = true,
                    values = new string[]
                    {
                        OAuth2AndOIDCConst.UrnLoA1,
                        OAuth2AndOIDCConst.UrnLoA2
                    }
                });
        }

        #endregion

        #region CIBA を通す

        /// <summary>CIBA の自己テストの結果</summary>
        /// <remarks>**画面で目視するためのもの。** 判定と、その理由と、途中の実値を持つ。</remarks>
        public class CibaResult
        {
            /// <summary>判定（NORMAL_END / ABNORMAL_END）</summary>
            public string Verdict { get; set; }

            /// <summary>その判定になった理由</summary>
            public string Reason { get; set; }

            /// <summary>認証要求の宛先（/ciba_authz）</summary>
            public string Endpoint { get; set; }

            /// <summary>送った認証要求（署名付き JWT）</summary>
            public string RequestObject { get; set; }

            /// <summary>認証要求の payload（JSON）</summary>
            public string RequestObjectJson { get; set; }

            /// <summary>/ciba_authz の応答（そのまま）</summary>
            public string AuthZResponse { get; set; }

            /// <summary>auth_req_id（取れなければ空）</summary>
            public string AuthReqId { get; set; }

            /// <summary>interval（秒。サーバが返した値）</summary>
            public string Interval { get; set; }

            /// <summary>expires_in（秒。サーバが返した値）</summary>
            public string ExpiresIn { get; set; }

            /// <summary>ポーリングの間隔（秒。最後に待った値。slow_down で増える）</summary>
            public int PollIntervalSeconds { get; set; }

            /// <summary>ポーリングした回数</summary>
            public int PollCount { get; set; }

            /// <summary>承認を待つ上限（秒）</summary>
            public int WaitLimitSeconds { get; set; }

            /// <summary>/token の最後の応答</summary>
            public string TokenResponse { get; set; }

            /// <summary>/userinfo の応答（トークンを取れたときだけ）</summary>
            public string UserInfoResponse { get; set; }
        }

        /// <summary>CIBA（FAPI-CIBA Profile）を最後まで通す</summary>
        /// <param name="clientId">client_id</param>
        /// <param name="loginHint">login_hint（プッシュ通知の宛先になる利用者）</param>
        /// <param name="maxWaitSeconds">承認を待つ上限（秒）</param>
        /// <returns>結果（画面で見せる）</returns>
        /// <remarks>
        /// **両アプリの HomeController に同文で在ったもの**を寄せた（#246）。
        ///
        /// **判定と、その理由を返す**（#246 の 3-a）。
        /// 以前は `?ret=OK_` ＋ 判定 という URL に移るだけで、
        /// **`OK_` が接頭辞だと読めず、`?ret=OK_ABNORMAL_END` の可否が分からなかった。**
        /// 失敗した理由（`/ciba_authz` の応答、ポーリングのエラー）も出ていなかった。
        ///
        /// **ポーリングは、サーバが返した `interval` に従い、上限で打ち切る**（同 3-b）。
        /// 以前は `Thread.Sleep(30)`（30 ミリ秒）で上限が無く、
        /// **承認されなければ要求の期限（既定 600 秒）まで `/token` を叩き続けていた**
        /// （画面のタブを閉じても止まらない。`authentication_device/CHEATSHEET.md` に記録があった）。
        ///
        /// **CIBA は認証デバイスの登録と承認が要る。**
        /// 端末が登録されていなければ `/ciba_authz` が受け付けないので、
        /// **そこで終わるのが正しい振る舞いである**（手順は `authentication_device/CHEATSHEET.md`）。
        /// </remarks>
        public static async Task<CibaResult> RunCibaProfileAsync(
            string clientId, string loginHint, int maxWaitSeconds)
        {
            CibaResult ret = new CibaResult()
            {
                Verdict = Const.VerdictAbnormalEnd,
                Reason = "",
                Endpoint = Config.OAuth2AuthorizationServerEndpointsRootURI + Config.CibaAuthorizeEndpoint,
                RequestObject = "",
                RequestObjectJson = "",
                AuthZResponse = "",
                AuthReqId = "",
                Interval = "",
                ExpiresIn = "",
                PollIntervalSeconds = 0,
                PollCount = 0,
                WaitLimitSeconds = maxWaitSeconds,
                TokenResponse = "",
                UserInfoResponse = ""
            };

            #region 認証要求を組み立てる（ES256。aud は Issuer Identifier）

            ret.RequestObject = SelfTestClient.CreateCibaRequestObject(
                clientId, "hoge " + OAuth2AndOIDCConst.Scope_Openid, loginHint,
                SelfTestClient.CreateClientNotificationToken(), GetPassword.Generate(4, 0));

            if (string.IsNullOrEmpty(ret.RequestObject))
            {
                ret.Reason = Resources.Diagnostics.SelfTestCibaRequestObjectInvalid;
                return ret;
            }

            ret.RequestObjectJson = CustomEncode.ByteToString(
                CustomEncode.FromBase64UrlString(ret.RequestObject.Split('.')[1]), CustomEncode.us_ascii);

            #endregion

            #region 認証要求を送る（CIBA Core 7.1.1 : request で直接。7.1 : クライアント認証つき）

            //  **登録の方法で認証する**（fapi_ciba の登録は MTLS か private_key_jwt に限る。#501。以前は秘密を Basic で送っていた）。
            ret.AuthZResponse = await SelfTestWebApi.CibaAuthZRequestAsync(
                new Uri(ret.Endpoint), ret.RequestObject,
                SelfTestClient.CredentialOf(clientId, OAuth2AndOIDCEnum.AuthMethods.client_secret_basic, ""));

            JObject authZ = SelfTestClient.TryReadJson(ret.AuthZResponse);

            if (authZ != null)
            {
                ret.AuthReqId = (string)authZ[OAuth2AndOIDCConst.auth_req_id] ?? "";
                ret.Interval = (string)authZ[OAuth2AndOIDCConst.PollingInterval] ?? "";
                ret.ExpiresIn = (string)authZ[OAuth2AndOIDCConst.expires_in] ?? "";
            }

            if (string.IsNullOrEmpty(ret.AuthReqId))
            {
                // **端末が登録されていなければ、ここで終わる。**
                ret.Reason = string.Format(Resources.Diagnostics.SelfTestCibaNotAccepted,
                    SelfTestClient.ErrorOf(authZ, Resources.Diagnostics.SelfTestResponseNotJson));
                return ret;
            }

            #endregion

            #region ポーリングする（interval に従い、上限で打ち切る）

            // **間隔はサーバが返した interval に従う**（CIBA Core 11。返らなければ設定値）。
            int interval = Config.CibaPollingIntervalSeconds;

            int fromServer = 0;
            if (int.TryParse(ret.Interval, out fromServer) && 0 < fromServer)
            {
                interval = fromServer;
            }

            // **要求の期限より長くは待たない**（期限が切れた後を叩いても変わらない）。
            int expiresIn = 0;
            if (int.TryParse(ret.ExpiresIn, out expiresIn) && 0 < expiresIn && expiresIn < ret.WaitLimitSeconds)
            {
                ret.WaitLimitSeconds = expiresIn;
            }

            Uri tokenEndpointUri = new Uri(
                Config.OAuth2AuthorizationServerEndpointsRootURI + Config.OAuth2TokenEndpoint);

            string authReqId = ret.AuthReqId;

            //  **クライアント認証は、ポーリングのたびに作り直す**（client_assertion の `jti` は 1 回だけ。#472・#501）。
            PollOutcome poll = await SelfTestClient.PollForTokenAsync(
                () => SelfTestWebApi.GetAccessTokenByCibaAsync(
                    tokenEndpointUri,
                    SelfTestClient.CredentialOf(clientId, OAuth2AndOIDCEnum.AuthMethods.client_secret_post, ""),
                    authReqId),
                interval, ret.WaitLimitSeconds);

            #endregion

            ret.Verdict = poll.Verdict;
            ret.Reason = poll.Reason;
            ret.PollIntervalSeconds = poll.IntervalSeconds;
            ret.PollCount = poll.Count;
            ret.TokenResponse = poll.TokenResponse;
            ret.UserInfoResponse = poll.UserInfoResponse;

            return ret;
        }

        #endregion

        #region Device Authorization Grant の承認を待つ

        /// <summary>Device Authorization Grant のポーリングの結果</summary>
        /// <remarks>**画面で目視するためのもの。**</remarks>
        public class DeviceAuthZResult
        {
            /// <summary>判定（NORMAL_END / ABNORMAL_END）</summary>
            public string Verdict { get; set; }

            /// <summary>その判定になった理由</summary>
            public string Reason { get; set; }

            /// <summary>ポーリング先（トークン エンドポイント）</summary>
            public string TokenEndpoint { get; set; }

            /// <summary>interval（秒。/device_authz が返した値）</summary>
            public string Interval { get; set; }

            /// <summary>ポーリングの間隔（秒。最後に待った値。slow_down で増える）</summary>
            public int PollIntervalSeconds { get; set; }

            /// <summary>ポーリングした回数</summary>
            public int PollCount { get; set; }

            /// <summary>承認を待つ上限（秒）</summary>
            public int WaitLimitSeconds { get; set; }

            /// <summary>/token の最後の応答</summary>
            public string TokenResponse { get; set; }

            /// <summary>/userinfo の応答（トークンを取れたときだけ）</summary>
            public string UserInfoResponse { get; set; }
        }

        /// <summary>Device Authorization Grant の承認を待つ（RFC 8628 3.4）</summary>
        /// <param name="clientId">client_id</param>
        /// <param name="deviceCode">device_code</param>
        /// <param name="interval">/device_authz が返した interval（空なら設定値）</param>
        /// <param name="maxWaitSeconds">承認を待つ上限（秒）</param>
        /// <returns>結果（画面で見せる）</returns>
        /// <remarks>
        /// **両アプリの HomeController に同文で在ったもの**を寄せた（#246）。
        ///
        /// **CIBA と同じ理由で、判定と理由を返す**（#246 の 3-a）。
        /// 以前は `?ret=OK_` ＋ 判定 という URL に移るだけだった。
        ///
        /// **間隔は `/device_authz` が返した `interval` に従う**（RFC 8628 3.5。#246 の 3-b）。
        /// 以前は `ExponentialBackoff(10, 5)` で、**上限は回数だけ**だった。
        ///
        /// **`interval` は画面（hidden）から戻ってくる値**なので、**設定値より短くはしない**（#294）。
        /// 短くできると、**問い合わせの回数を外から増やせた**（1 秒なら 60 秒で 60 回）。
        /// </remarks>
        public static async Task<DeviceAuthZResult> RunDeviceAuthZPollingAsync(
            string clientId, string deviceCode, string interval, int maxWaitSeconds)
        {
            DeviceAuthZResult ret = new DeviceAuthZResult()
            {
                Verdict = Const.VerdictAbnormalEnd,
                Reason = "",
                TokenEndpoint = Config.OAuth2AuthorizationServerEndpointsRootURI + Config.OAuth2TokenEndpoint,
                Interval = interval ?? "",
                PollIntervalSeconds = 0,
                PollCount = 0,
                WaitLimitSeconds = maxWaitSeconds,
                TokenResponse = "",
                UserInfoResponse = ""
            };

            if (string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(deviceCode))
            {
                ret.Reason = Resources.Diagnostics.SelfTestDeviceCodeMissing;
                return ret;
            }

            // **間隔はサーバが返した interval に従う**（返らなければ設定値）。
            int seconds = Config.DeviceAuthZPollingIntervalSeconds;

            int fromServer = 0;
            if (int.TryParse(ret.Interval, out fromServer) && seconds < fromServer)
            {
                // **長くするのだけ従う**（短い値は設定値で頭を押さえる。#294）
                seconds = fromServer;
            }

            Uri tokenEndpointUri = new Uri(ret.TokenEndpoint);

            PollOutcome poll = await SelfTestClient.PollForTokenAsync(
                () => SelfTestWebApi.GetAccessTokenByDeviceAuthZAsync(
                    tokenEndpointUri, clientId, deviceCode),
                seconds, ret.WaitLimitSeconds);

            ret.Verdict = poll.Verdict;
            ret.Reason = poll.Reason;
            ret.PollIntervalSeconds = poll.IntervalSeconds;
            ret.PollCount = poll.Count;
            ret.TokenResponse = poll.TokenResponse;
            ret.UserInfoResponse = poll.UserInfoResponse;

            return ret;
        }

        #endregion

        #region ポーリング（CIBA と Device Authorization Grant で共通）

        /// <summary>ポーリングの結果</summary>
        private class PollOutcome
        {
            /// <summary>判定（NORMAL_END / ABNORMAL_END）</summary>
            public string Verdict { get; set; }

            /// <summary>その判定になった理由</summary>
            public string Reason { get; set; }

            /// <summary>最後に待った間隔（秒）</summary>
            public int IntervalSeconds { get; set; }

            /// <summary>問い合わせた回数</summary>
            public int Count { get; set; }

            /// <summary>/token の最後の応答</summary>
            public string TokenResponse { get; set; }

            /// <summary>/userinfo の応答（トークンを取れたときだけ）</summary>
            public string UserInfoResponse { get; set; }
        }

        /// <summary>承認されるまでトークン エンドポイントに問い合わせる</summary>
        /// <param name="requestToken">トークン要求（1 回分）</param>
        /// <param name="intervalSeconds">間隔（秒）</param>
        /// <param name="waitLimitSeconds">承認を待つ上限（秒）</param>
        /// <returns>結果</returns>
        /// <remarks>
        /// **CIBA（CIBA Core 11）と Device Authorization Grant（RFC 8628 3.4 / 3.5）は、
        /// 同じ形のポーリングである**（`authorization_pending` なら続け、`slow_down` なら
        /// 間隔を 5 秒増やし、それ以外なら終わる。エラー コードの文字列も同じ）。
        /// **二重に書かないよう、ここに 1 つだけ置く**（#246 の 3-b）。
        ///
        /// **上限で打ち切る。** 承認されないと画面が返らないままになるため。
        /// </remarks>
        private static async Task<PollOutcome> PollForTokenAsync(
            Func<Task<string>> requestToken, int intervalSeconds, int waitLimitSeconds)
        {
            PollOutcome ret = new PollOutcome()
            {
                Verdict = Const.VerdictAbnormalEnd,
                Reason = "",
                IntervalSeconds = intervalSeconds,
                Count = 0,
                TokenResponse = "",
                UserInfoResponse = ""
            };

            DateTime deadline = DateTime.Now.AddSeconds(waitLimitSeconds);

            while (true)
            {
                ret.Count++;

                ret.TokenResponse = await requestToken();

                JObject token = SelfTestClient.TryReadJson(ret.TokenResponse);
                string error = (token == null) ? "" : ((string)token[OAuth2AndOIDCConst.error] ?? "");

                if (token != null && string.IsNullOrEmpty(error))
                {
                    // 正常系（トークンを取れた）
                    ret.UserInfoResponse = await SelfTestWebApi.GetUserInfoAsync(
                        (string)token[OAuth2AndOIDCConst.AccessToken]);

                    ret.Verdict = Const.VerdictNormalEnd;
                    ret.Reason = Resources.Diagnostics.SelfTestReachedUserInfo;
                    return ret;
                }

                if (error == OAuth2AndOIDCEnum.CibaState.slow_down.ToStringByEmit())
                {
                    // **slow_down は「続けてよいが、間隔を 5 秒増やせ」。**
                    //   このサーバは返さない（返す経路が保留になっている）が、
                    //   **クライアントとしては従うのが正しい**ので、ここで足す。
                    ret.IntervalSeconds += 5;
                }
                else if (error != OAuth2AndOIDCEnum.CibaState.authorization_pending.ToStringByEmit())
                {
                    // **authorization_pending 以外は、待っても変わらない**（拒否・期限切れなど）。
                    ret.Reason = string.Format(Resources.Diagnostics.SelfTestPollingEnded,
                        SelfTestClient.ErrorOf(token, Resources.Diagnostics.SelfTestResponseNotJson));
                    return ret;
                }

                if (deadline <= DateTime.Now)
                {
                    ret.Reason = string.Format(Resources.Diagnostics.SelfTestPollingTimedOut, waitLimitSeconds);
                    return ret;
                }

                // **残り時間より長くは待たない**（#294）。
                //   **間隔は画面（hidden）から来ることがある**ので、大きな値だと
                //   **1 回の要求で上限を大きく越えて待ち続けた**（承認待ちの間）。
                //   **net48 は executionTimeout（110 秒）で打ち切られる**ので、越えないことにも意味がある。
                TimeSpan remaining = deadline - DateTime.Now;
                TimeSpan wait = TimeSpan.FromSeconds(ret.IntervalSeconds);

                if (remaining < wait)
                {
                    // 負の値は Task.Delay が例外にする（直前の判定との間に過ぎた場合）
                    wait = (remaining < TimeSpan.Zero) ? TimeSpan.Zero : remaining;
                }

                await Task.Delay(wait);
            }
        }

        #endregion

        #region SAML2 の応答（Assertion）を読む

        /// <summary>SAML2 の応答（SAMLResponse）を検証し、目視できる形にする</summary>
        /// <param name="samlResponse">SAMLResponse（受け取ったまま）</param>
        /// <param name="queryString">クエリ文字列（Redirect Binding のときだけ。署名の対象。SigAlg も読む）</param>
        /// <param name="relayState">RelayState</param>
        /// <param name="expectedRelayState">送った state（照合する。無ければ空）</param>
        /// <param name="isGet">GET（Redirect Binding）で受け取ったか</param>
        /// <param name="expectedAcsUrl">自分の ACS URL（#276。Recipient と照合する。空なら照合しない）</param>
        /// <param name="expectedInResponseTo">送った AuthnRequest の ID（空なら照合しない）</param>
        /// <returns>結果（画面で見せる）</returns>
        /// <remarks>
        /// **検証の本体は Open棟梁 の `SAML2Client.VerifyResponseWithReason`**（#286 の段階 1 / #294）。
        ///
        /// **ここは「自己テストの SP 役」としての引数を埋めるだけ**である。
        ///
        /// | 引数 | 自己テストが渡すもの |
        /// |---|---|
        /// | 証明書 | **自分の証明書**（`SigningKeys.RsaCerFilePath`。サーバ側のキー `RsaCerFilePath`、空なら `SpRp_RsaCerFilePath`。#339） — **IdP ＝ SP なので、相手の証明書が自分のもの**である |
        /// | 期待 Issuer | **自分の `CmnServerParams.IssuerId`** |
        ///
        /// **ID 連携（#286）は、同じ本体に上流の証明書と EntityID を渡す。**
        /// **引数が違うだけで、判定は 1 か所である。**
        /// </remarks>
        public static SAML2VerifyResult VerifySaml2Response(
            string samlResponse, string queryString,
            string relayState, string expectedRelayState, bool isGet,
            string expectedAcsUrl = null, string expectedInResponseTo = null, string expectedSpEntityId = null)
        {
            //  **読めない証明書は、鍵が無いものとして扱う**（`NoKey` で落ちる）。
            //  **POST Binding のときは、クエリ文字列を渡さない**（空なら POST として検証する）。
            return SAML2Client.VerifyResponseWithReason(
                isGet ? queryString : null, isGet ? null : samlResponse,
                new RSA[] { CmnSaml2Response.RsaFromCerFile(SigningKeys.RsaCerFilePath) },
                CmnServerParams.IssuerId, expectedSpEntityId, expectedAcsUrl, expectedInResponseTo,
                relayState, expectedRelayState, null);
        }

        #endregion

        #region 応答を読む

        /// <summary>JSON として読む</summary>
        /// <param name="text">応答</param>
        /// <returns>JObject（読めなければ null）</returns>
        /// <remarks>**応答が JSON でなくても例外にしない**（#241 と同じ方針）。</remarks>
        private static JObject TryReadJson(string text)
        {
            try
            {
                return (JObject)JsonConvert.DeserializeObject(text ?? "");
            }
            catch
            {
                // エラー画面の HTML などが返っている。呼び出し側が生の応答を見せる。
                return null;
            }
        }

        /// <summary>応答から error / error_description を読む（画面に出す文字列）</summary>
        /// <param name="json">応答（null 可）</param>
        /// <param name="whenNull">JSON でなかったときの文字列</param>
        /// <returns>表示する文字列</returns>
        private static string ErrorOf(JObject json, string whenNull)
        {
            if (json == null)
            {
                return whenNull;
            }

            string error = (string)json[OAuth2AndOIDCConst.error] ?? Resources.Diagnostics.SelfTestNoError;
            string description = (string)json[OAuth2AndOIDCConst.error_description] ?? "";

            return string.IsNullOrEmpty(description) ? error : (error + " : " + description);
        }

        #endregion

        #region 預ける（/ros・/par）

        /// <summary>預けた結果</summary>
        public class PushResult
        {
            /// <summary>預け先のエンドポイント</summary>
            public string Endpoint { get; set; }

            /// <summary>預けた Request Object（署名付き JWT）</summary>
            public string RequestObject { get; set; }

            /// <summary>Request Object の payload（JSON）</summary>
            public string RequestObjectJson { get; set; }

            /// <summary>応答（そのまま）</summary>
            public string Response { get; set; }

            /// <summary>request_uri（取れなければ空）</summary>
            public string RequestUri { get; set; }

            /// <summary>expires_in（`/par` だけが返す。無ければ空）</summary>
            public string ExpiresIn { get; set; }

            /// <summary>送ったクライアント認証の方法（`/par` だけ。`/ros` は認証しないので空。#345）</summary>
            public string AuthMethod { get; set; }
        }

        /// <summary>Request Object を `/ros` に預ける（独自。RFC 9101 §5.2.1 の任意機能）</summary>
        /// <param name="clientId">client_id</param>
        /// <param name="responseType">response_type</param>
        /// <param name="responseMode">response_mode</param>
        /// <param name="redirectUri">redirect_uri</param>
        /// <param name="state">state</param>
        /// <param name="nonce">nonce</param>
        /// <param name="claims">claims</param>
        /// <param name="codeChallenge">code_challenge（S256。空なら入れない。#345）</param>
        /// <param name="scopes">scope（null なら OIDC のスコープ。FAPI1 の OIDC でないボタンが変える。#498）</param>
        /// <returns>預けた結果</returns>
        /// <remarks>**クライアント認証は無い**（Request Object の署名だけを見る口）。</remarks>
        public static async Task<PushResult> RegisterRequestObjectAsync(
            string clientId, string responseType, string responseMode,
            string redirectUri, string state, string nonce, ClaimsInRO claims,
            string codeChallenge, string scopes = null)
        {
            //  **送り先は自分自身なので、サーバの値（`Config`）で組み立てる**（OpenTouryo#666。#339）。
            string endpoint = Config.OAuth2AuthorizationServerEndpointsRootURI
                + Config.RequestObjectRegUri;

            PushResult ret = SelfTestClient.NewResult(endpoint, SelfTestClient.CreateRequestObject(
                clientId, responseType, responseMode,
                redirectUri, scopes ?? Const.OidcScopes, state, nonce, claims, codeChallenge));

            if (string.IsNullOrEmpty(ret.RequestObject))
            {
                return ret;
            }

            ret.Response = await SelfTestWebApi.RegisterRequestObjectAsync(
                new Uri(endpoint), ret.RequestObject);

            SelfTestClient.ReadResponse(ret);

            return ret;
        }

        /// <summary>認可リクエストを `/par` に預ける（PAR。RFC 9126）</summary>
        /// <param name="clientId">client_id</param>
        /// <param name="responseType">response_type</param>
        /// <param name="responseMode">response_mode</param>
        /// <param name="redirectUri">redirect_uri</param>
        /// <param name="state">state</param>
        /// <param name="nonce">nonce</param>
        /// <param name="claims">claims</param>
        /// <param name="codeChallenge">code_challenge（S256。空なら入れない。#345）</param>
        /// <returns>預けた結果（`AuthMethod` に、送ったクライアント認証の方法）</returns>
        /// <remarks>
        /// **`/ros` との違いはクライアント認証**（RFC 9126 §2）。
        /// **FAPI 2.0 はこれを MTLS か private_key_jwt に限っている。**
        /// **方法は登録の `token_endpoint_auth_method` で決める**（`CredentialOf`。#345）。
        /// 明示していない登録は、従来どおり private_key_jwt で送る。
        /// </remarks>
        public static async Task<PushResult> PushAuthorizationRequestAsync(
            string clientId, string responseType, string responseMode,
            string redirectUri, string state, string nonce, ClaimsInRO claims,
            string codeChallenge)
        {
            //  **送り先は自分自身なので、サーバの値（`Config`）で組み立てる**（OpenTouryo#666。#339）。
            string endpoint = Config.OAuth2AuthorizationServerEndpointsRootURI
                + Config.AuthRequestPushUri;

            PushResult ret = SelfTestClient.NewResult(endpoint, SelfTestClient.CreateRequestObject(
                clientId, responseType, responseMode,
                redirectUri, Const.OidcScopes, state, nonce, claims, codeChallenge));

            ClientCredential credential = SelfTestClient.CredentialOf(
                clientId, OAuth2AndOIDCEnum.AuthMethods.private_key_jwt, Const.OidcScopes);

            ret.AuthMethod = credential.AuthMethod.ToStringByEmit();

            if (string.IsNullOrEmpty(ret.RequestObject))
            {
                return ret;
            }

            ret.Response = await SelfTestWebApi.PushAuthorizationRequestAsync(
                new Uri(endpoint), ret.RequestObject, credential);

            SelfTestClient.ReadResponse(ret);

            return ret;
        }

        /// <summary>結果の入れ物を作る</summary>
        /// <param name="endpoint">預け先</param>
        /// <param name="requestObject">Request Object</param>
        /// <returns>PushResult</returns>
        private static PushResult NewResult(string endpoint, string requestObject)
        {
            PushResult ret = new PushResult()
            {
                Endpoint = endpoint,
                RequestObject = requestObject,
                RequestObjectJson = "",
                Response = "",
                RequestUri = "",
                ExpiresIn = "",
                AuthMethod = ""
            };

            if (!string.IsNullOrEmpty(requestObject))
            {
                // 目視のために payload を JSON で持つ（署名の検証は済んでいる）。
                ret.RequestObjectJson = CustomEncode.ByteToString(
                    CustomEncode.FromBase64UrlString(requestObject.Split('.')[1]), CustomEncode.us_ascii);
            }

            return ret;
        }

        /// <summary>応答から request_uri / expires_in を取り出す</summary>
        /// <param name="ret">PushResult</param>
        /// <remarks>**応答が JSON でなくても例外にしない**（#241 と同じ方針）。</remarks>
        private static void ReadResponse(PushResult ret)
        {
            try
            {
                JObject json = (JObject)JsonConvert.DeserializeObject(ret.Response ?? "");

                if (json != null)
                {
                    ret.RequestUri = (string)json[OAuth2AndOIDCConst.request_uri] ?? "";
                    ret.ExpiresIn = (string)json[OAuth2AndOIDCConst.expires_in] ?? "";
                }
            }
            catch
            {
                // 応答が JSON でない（エラー画面など）。呼び出し側は Response を見せる。
            }
        }

        #endregion
    }
}
