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
//* クラス名        ：PublicClientRefreshTokenTests
//* クラス日本語名  ：RT-506 秘密を持たないクライアントは、client_id だけで refresh_token を使って更新できる（RFC 6749 §6）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/09  玄人 幸道         新規（#506）
//*  2026/12/30  玄人 幸道         TokenEndpointAsync・RefreshAsync・PostAsync・Proof を internal に（RT-634 が使う。#634）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-506. **秘密を持たないクライアント（SPA・ネイティブ。PKCE で引き換える）は、受け取った refresh_token を、client_id だけで使える**。
    /// </summary>
    /// <remarks>
    /// **RFC 6749 §6 は、コンフィデンシャル クライアントか、資格情報を発行したクライアントにだけ、更新での認証を求める。**
    /// **以前は refresh_token の経路が資格情報の認証を必須にしていた**ので、秘密を持たないクライアントに出した refresh_token が、
    /// 更新で `invalid_client`（`Invalid credential.`）になった（出す側と使う側の条件が合っていなかった。#506。OpenTouryo#762 の SPA の E2E で見つかった）。
    ///
    /// - **公開クライアントの refresh_token は、入れ替え（#188）と DPoP の鍵の縛り（#311）で守る**（RFC 9700 §4.14.2）。どちらも測る
    /// - **秘密を持つクライアントは、従来どおり認証が要る**（対照）
    /// - 公開クライアントは、同梱の `AuthenticationDevice_Web`（normal。`client_secret` も鍵も無い）を使う
    /// </remarks>
    public class PublicClientRefreshTokenTests : TargetTestBase
    {
        /// <summary>RFC 7636 附録 B の code_verifier</summary>
        private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>RFC 7636 附録 B の code_challenge（S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PublicClientRefreshTokenTests(ITestOutputHelper output) : base(output) { }

        #region RT-506.1

        /// <summary>RT-506.1 秘密を持たないクライアントは、client_id だけで更新でき、refresh_token は入れ替わり、再利用で一族ごと失効する</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50601_秘密を持たないクライアントはclient_idだけで更新できる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-506.1",
                    "**秘密を持たないクライアント（PKCE で引き換えた）は、`client_id` だけで refresh_token を使って更新できる。refresh_token は入れ替わり、使用済みのものを再び出すと、一族ごと失効する**",
                    "**RFC 6749 §6 は、コンフィデンシャル クライアントか、資格情報を発行したクライアントにだけ、更新での認証を求める。**"
                    + "**RFC 9700 §4.14.2 は、公開クライアントの refresh_token を、送信者に縛るか入れ替えることを求める。**"
                    + "**以前は `invalid_client`（`Invalid credential.`）で断っていた**（#506）。",
                    "RFC 6749 §6 / RFC 9700 §4.14.2 / #506");

                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);

                r.Target("POST /token（grant_type=refresh_token。client_name=" + KnownClients.AuthenticationDeviceWeb
                    + "。normal。client_secret も鍵も無い。client_id だけを送る）");

                r.Step("(1) PKCE（S256）で認可コードを引き換え、refresh_token を受け取る");

                JsonResponse issued = await PublicClientRefreshTokenTests.ExchangeAsync(client, pub, null);

                r.VerifyEqual("引き換え : HTTP 200", "200", ((int)issued.StatusCode).ToString());

                string first = issued.RefreshToken;

                Skip.If(string.IsNullOrEmpty(first), "この配備は refresh_token を返していません（EnableRefreshToken）。");

                r.Step("(2) client_id だけ（秘密も証明も無し）で更新する");

                JsonResponse refreshed = await PublicClientRefreshTokenTests.RefreshAsync(client, pub.ClientId, first, null);

                r.VerifyEqual("更新 : HTTP 200", "200", ((int)refreshed.StatusCode).ToString());
                r.Verify("更新 : access_token が出る", !string.IsNullOrEmpty(refreshed.AccessToken),
                    "出る", !string.IsNullOrEmpty(refreshed.AccessToken) ? "出た"
                        : "**error=" + (refreshed.Error ?? "なし") + "（" + (refreshed.String("error_description") ?? "") + "）**");

                string second = refreshed.RefreshToken;

                r.Verify("更新 : refresh_token は入れ替わる（新しい値が返る）",
                    !string.IsNullOrEmpty(second) && second != first,
                    "新しい値", string.IsNullOrEmpty(second) ? "**返らない**" : (second != first ? "新しい値" : "**同じ値**"));

                r.Step("(3) 使用済みの（入れ替える前の）refresh_token を、もう一度出す");

                JsonResponse reused = await PublicClientRefreshTokenTests.RefreshAsync(client, pub.ClientId, first, null);

                r.VerifyEqual("再利用 : HTTP 400", "400", ((int)reused.StatusCode).ToString());
                r.VerifyEqual("再利用 : invalid_grant", "invalid_grant", reused.Error ?? "（無い）");

                r.Step("(4) 再利用に気付いたので、入れ替えた後の refresh_token も使えない（一族ごと失効。#188）");

                JsonResponse family = await PublicClientRefreshTokenTests.RefreshAsync(client, pub.ClientId, second, null);

                r.VerifyEqual("一族 : invalid_grant", "invalid_grant", family.Error ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region RT-506.2

        /// <summary>RT-506.2 秘密を持たないクライアントの refresh_token は、DPoP の鍵に縛られ、同じ鍵の証明でだけ更新できる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50602_秘密を持たないクライアントのrefresh_tokenはDPoPの鍵に縛られる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-506.2",
                    "**秘密を持たないクライアントが DPoP の証明を添えて受け取った refresh_token は、その鍵に縛られる。証明なし・別の鍵の証明の更新は `invalid_grant` で断り、同じ鍵の証明なら更新でき、入れ替えた後も縛りは続く**",
                    "**RFC 9449 §5 は、公開クライアントの refresh_token を、DPoP の鍵に縛ることを求める**（秘密を持つクライアントは縛らない。`RT-311.11`）。"
                    + "**以前は公開クライアントが更新できなかった**ので、この縛りを E2E で測れなかった（#506）。"
                    + "**断るのは消費する前**なので、断られた後も同じ refresh_token でやり直せる。",
                    "RFC 9449 §5 / RFC 9700 §4.14.2 / #506");

                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);
                string tokenEndpoint = await PublicClientRefreshTokenTests.TokenEndpointAsync(client);

                r.Target("POST /token（grant_type=refresh_token。client_name=" + KnownClients.AuthenticationDeviceWeb + "。client_id だけ。DPoP）");

                r.Step("(1) EC の鍵の DPoP の証明を添えて、PKCE で認可コードを引き換える");

                JsonResponse issued = await PublicClientRefreshTokenTests.ExchangeAsync(client, pub,
                    PublicClientRefreshTokenTests.Proof(client, tokenEndpoint, true), tokenEndpoint);

                r.VerifyEqual("引き換え : token_type が DPoP", "DPoP", issued.String("token_type") ?? "なし");

                string refreshToken = issued.RefreshToken;

                Skip.If(string.IsNullOrEmpty(refreshToken), "この配備は refresh_token を返していません（EnableRefreshToken）。");

                r.Step("(2) 証明なしで更新する");

                JsonResponse noProof = await PublicClientRefreshTokenTests.RefreshAsync(client, pub.ClientId, refreshToken, null, tokenEndpoint);

                r.VerifyEqual("証明なし : HTTP 400", "400", ((int)noProof.StatusCode).ToString());
                r.VerifyEqual("証明なし : invalid_grant", "invalid_grant", noProof.Error ?? "（無い）");

                r.Step("(3) 別の鍵（RSA）の証明で更新する");

                JsonResponse otherKey = await PublicClientRefreshTokenTests.RefreshAsync(client, pub.ClientId, refreshToken,
                    PublicClientRefreshTokenTests.Proof(client, tokenEndpoint, false), tokenEndpoint);

                r.VerifyEqual("別の鍵 : HTTP 400", "400", ((int)otherKey.StatusCode).ToString());
                r.VerifyEqual("別の鍵 : invalid_grant", "invalid_grant", otherKey.Error ?? "（無い）");

                r.Step("(4) 同じ鍵（EC）の証明で更新する（断られた後も、同じ refresh_token でやり直せる）");

                JsonResponse sameKey = await PublicClientRefreshTokenTests.RefreshAsync(client, pub.ClientId, refreshToken,
                    PublicClientRefreshTokenTests.Proof(client, tokenEndpoint, true), tokenEndpoint);

                r.VerifyEqual("同じ鍵 : HTTP 200", "200", ((int)sameKey.StatusCode).ToString());
                r.VerifyEqual("同じ鍵 : token_type が DPoP", "DPoP", sameKey.String("token_type") ?? "なし");

                string rotated = sameKey.RefreshToken;

                Assert.False(string.IsNullOrEmpty(rotated), "前提: 入れ替えた refresh_token が返ること（" + sameKey.ToString() + "）");

                r.Step("(5) 入れ替えた refresh_token を、証明なしで出す（縛りは引き継がれる。#311 の段階 4）");

                JsonResponse rotatedNoProof = await PublicClientRefreshTokenTests.RefreshAsync(client, pub.ClientId, rotated, null, tokenEndpoint);

                r.VerifyEqual("入れ替えた後・証明なし : invalid_grant", "invalid_grant", rotatedNoProof.Error ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region RT-506.3

        /// <summary>RT-506.3 秘密を持つクライアントは、従来どおり認証が要り、ほかのクライアントの refresh_token は使えない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50603_秘密を持つクライアントは従来どおり認証が要る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-506.3",
                    "**秘密を持つクライアントは、client_id だけでは更新できない（`invalid_client`）。秘密を持たないクライアントも、ほかのクライアントに出した refresh_token は使えず（`invalid_grant`）、持ち主の refresh_token は消費されない**",
                    "**RFC 6749 §6 は、コンフィデンシャル クライアントと、資格情報を発行したクライアントには、更新での認証を求める**"
                    + "（`client_secret` を持つ `TestClient` は、登録の認証方法が空でも、これに当たる）。"
                    + "**refresh_token は、出したクライアントにだけ使わせる**（RFC 6749 §6「bound to the client」。#294）。",
                    "RFC 6749 §6 / RFC 6749 §5.2 / RFC 6749 §10.4 / #506");

                ClientRegistration confidential = Flows.Registration(client, KnownClients.TestClient);
                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);
                ClientRegistration otherPub = Flows.Registration(client, KnownClients.AuthenticationDevice);

                r.Target("POST /token（grant_type=refresh_token。秘密を持つ " + KnownClients.TestClient + "・秘密を持たない "
                    + KnownClients.AuthenticationDeviceWeb + "・" + KnownClients.AuthenticationDevice + "）");

                r.Step("(1) 秘密を持つクライアントの refresh_token を、client_secret を付けずに出す");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.TestClient);

                string confidentialRt = token.RefreshToken;

                Skip.If(string.IsNullOrEmpty(confidentialRt), "この配備は refresh_token を返していません（EnableRefreshToken）。");

                JsonResponse noSecret = await PublicClientRefreshTokenTests.RefreshAsync(client, confidential.ClientId, confidentialRt, null);

                //  **invalid_client は 401 で返す**（RFC 6749 §5.2 : 401 を返してよい。トークン エンドポイントの従来の振る舞い）。
                r.VerifyEqual("秘密を持つクライアント・秘密なし : HTTP 401", "401", ((int)noSecret.StatusCode).ToString());
                r.VerifyEqual("秘密を持つクライアント・秘密なし : invalid_client", "invalid_client", noSecret.Error ?? "（無い）");

                r.Step("(2) 対照：同じ refresh_token を、client_secret を付けて出す（従来どおり通る）");

                JsonResponse withSecret = await Flows.RefreshAsync(client, confidential, confidentialRt);

                r.VerifyEqual("秘密を持つクライアント・秘密あり : HTTP 200", "200", ((int)withSecret.StatusCode).ToString());

                r.Step("(3) 秘密を持たないクライアントの refresh_token を、ほかの秘密を持たないクライアントの client_id で出す");

                JsonResponse issued = await PublicClientRefreshTokenTests.ExchangeAsync(client, pub, null);
                string pubRt = issued.RefreshToken;

                Assert.False(string.IsNullOrEmpty(pubRt), "前提: refresh_token が返ること（" + issued.ToString() + "）");

                JsonResponse stolen = await PublicClientRefreshTokenTests.RefreshAsync(client, otherPub.ClientId, pubRt, null);

                r.VerifyEqual("ほかのクライアント : HTTP 400", "400", ((int)stolen.StatusCode).ToString());
                r.VerifyEqual("ほかのクライアント : invalid_grant", "invalid_grant", stolen.Error ?? "（無い）");

                r.Step("(4) 持ち主が、同じ refresh_token で更新する（ほかのクライアントが出しても消費されない）");

                JsonResponse owner = await PublicClientRefreshTokenTests.RefreshAsync(client, pub.ClientId, pubRt, null);

                r.VerifyEqual("持ち主 : HTTP 200", "200", ((int)owner.StatusCode).ToString());

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>Discovery が広告する `/token` の URL（DPoP の `htu`）</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>URL</returns>
        internal static async Task<string> TokenEndpointAsync(IdPClient client)
        {
            JsonResponse res = await client.GetJsonAsync("/.well-known/openid-configuration");

            string endpoint = res.String("token_endpoint");

            Skip.If(string.IsNullOrEmpty(endpoint), "Discovery が token_endpoint を広告していません。");

            return endpoint;
        }

        /// <summary>PKCE（S256）で認可コードを取り、client_id と code_verifier だけで引き換える</summary>
        /// <param name="client">IdPClient（サインイン済み）</param>
        /// <param name="reg">秘密を持たないクライアント</param>
        /// <param name="proof">`DPoP` ヘッダの値（null なら付けない）</param>
        /// <param name="tokenEndpoint">広告された token_endpoint（proof を付けるとき）</param>
        /// <returns>応答</returns>
        private static async Task<JsonResponse> ExchangeAsync(
            IdPClient client, ClientRegistration reg, string proof, string tokenEndpoint = null)
        {
            AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                client, reg, "openid email", "state-rt506", "nonce-rt506", reg.RedirectUri,
                new Dictionary<string, string>()
                {
                    { "code_challenge", PublicClientRefreshTokenTests.Challenge },
                    { "code_challenge_method", "S256" }
                });

            Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが取得できること（" + authz.ToString() + "）");

            return await PublicClientRefreshTokenTests.PostAsync(client, tokenEndpoint, proof,
                new Dictionary<string, string>()
                {
                    { "grant_type", "authorization_code" },
                    { "code", authz.Code },
                    { "client_id", reg.ClientId },
                    { "code_verifier", PublicClientRefreshTokenTests.Verifier },
                    { "redirect_uri", reg.RedirectUri }
                });
        }

        /// <summary>client_id だけで（client_secret を送らずに）更新する</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="refreshToken">refresh_token</param>
        /// <param name="proof">`DPoP` ヘッダの値（null なら付けない）</param>
        /// <param name="tokenEndpoint">広告された token_endpoint（proof を付けるとき）</param>
        /// <returns>応答</returns>
        internal static Task<JsonResponse> RefreshAsync(
            IdPClient client, string clientId, string refreshToken, string proof, string tokenEndpoint = null)
        {
            return PublicClientRefreshTokenTests.PostAsync(client, tokenEndpoint, proof,
                new Dictionary<string, string>()
                {
                    { "grant_type", "refresh_token" },
                    { "refresh_token", refreshToken },
                    { "client_id", clientId }
                });
        }

        /// <summary>`/token` を叩く（DPoP の証明を付けられる）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="tokenEndpoint">広告された token_endpoint（null なら既定の `/token`）</param>
        /// <param name="proof">`DPoP` ヘッダの値（null なら付けない）</param>
        /// <param name="form">フォーム</param>
        /// <returns>応答</returns>
        internal static Task<JsonResponse> PostAsync(
            IdPClient client, string tokenEndpoint, string proof, IDictionary<string, string> form)
        {
            if (string.IsNullOrEmpty(proof))
            {
                return client.TokenAsync(form);
            }

            return client.PostJsonAsync(client.ToLocalUrl(tokenEndpoint), form,
                new Dictionary<string, string>() { { "DPoP", proof } });
        }

        /// <summary>DPoP の証明を作る（`/token` 向け）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="tokenEndpoint">宛先</param>
        /// <param name="es256">true なら ES256（EC の鍵）、false なら RS256（**別の鍵**）</param>
        /// <returns>証明</returns>
        internal static string Proof(IdPClient client, string tokenEndpoint, bool es256)
        {
            return JwsSigner.SignDPoP(client, new Dictionary<string, object>()
            {
                { "jti", Guid.NewGuid().ToString("N") },
                { "htm", "POST" },
                { "htu", tokenEndpoint },
                { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() }
            }, es256);
        }

        #endregion
    }
}
