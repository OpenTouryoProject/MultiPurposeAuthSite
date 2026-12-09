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
//* クラス名        ：PublicClientRevocationTests
//* クラス日本語名  ：RT-508 秘密を持たないクライアントは、client_id だけで、自分に出したトークンを /revoke で失効できる（RFC 7009 §2.1・§5）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/09  玄人 幸道         新規（#508）
//**********************************************************************************

using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-508. **秘密を持たないクライアント（SPA・ネイティブ。PKCE で引き換える）は、`client_id` だけで、自分に出したトークンを `/revoke` で失効できる**。
    /// </summary>
    /// <remarks>
    /// **RFC 7009 §2.1 は、失効の要求にクライアント認証を含めることを求めるが、公開クライアント（資格情報を持たない）は `client_id` で自分を示す**
    /// （§5 は公開クライアントの失効を想定している）。**以前は `/revoke` がクライアント認証を必須にしていた**ので、
    /// 秘密を持たないクライアントは、ログアウトのときに refresh_token を失効させられなかった（`invalid_client`。#508。#506 の別モデルのレビューで見つかった）。
    ///
    /// - **ほかのクライアントに出したトークンは、従来どおり失効させない**（RFC 7009 §2.1：トークンが要求したクライアントに出したものか確かめる）
    /// - **`/introspect` は開かない**（資源サーバの口。RFC 7662 §2.1 は何らかの認可を求める）
    /// - **秘密を持つクライアントは、従来どおり認証が要る**（対照）
    /// - Discovery の `revocation_endpoint_auth_methods_supported` に `none` が出ることは、`RT-294.49` が測る
    /// </remarks>
    public class PublicClientRevocationTests : TargetTestBase
    {
        /// <summary>RFC 7636 附録 B の code_verifier</summary>
        private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>RFC 7636 附録 B の code_challenge（S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PublicClientRevocationTests(ITestOutputHelper output) : base(output) { }

        #region RT-508.1

        /// <summary>RT-508.1 秘密を持たないクライアントは、client_id だけで、自分の refresh_token と access_token を失効できる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50801_秘密を持たないクライアントはclient_idだけで失効できる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-508.1",
                    "**秘密を持たないクライアントは、`client_id` だけ（秘密も証明も無し）で、自分に出した refresh_token と access_token を `/revoke` で失効でき、失効したものは使えなくなる**",
                    "**RFC 7009 §2.1 は、トークン エンドポイントと同じクライアント認証を求める。公開クライアントは資格情報を持たないので、`client_id` で自分を示す**（§5 は公開クライアントの失効を想定している）。"
                    + "**以前は `invalid_client`（`Invalid credential.`）で断っていた**（#508）。",
                    "RFC 7009 §2.1 / RFC 7009 §5 / #508");

                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);

                r.Target("POST /revoke（client_name=" + KnownClients.AuthenticationDeviceWeb + "。normal。client_secret も鍵も無い。client_id だけを送る）");

                r.Step("(1) PKCE（S256）で認可コードを引き換え、access_token と refresh_token を受け取る");

                JsonResponse issued = await PublicClientRevocationTests.ExchangeAsync(client, pub);

                r.VerifyEqual("引き換え : HTTP 200", "200", ((int)issued.StatusCode).ToString());

                Skip.If(string.IsNullOrEmpty(issued.RefreshToken), "この配備は refresh_token を返していません（EnableRefreshToken）。");

                r.Step("(2) client_id だけで access_token を失効させ、/userinfo に出す（refresh_token を先に失効させると、同じ認可から出た access_token も失効するので、先に測る。RFC 7009 §2.1）");

                JsonResponse before = await client.UserInfoAsync(issued.AccessToken);

                Assert.True(PublicClientRevocationTests.UserInfoAccepted(before), "前提: 失効させる前は /userinfo が応答すること（" + before.ToString() + "）");

                JsonResponse revokedAt = await PublicClientRevocationTests.RevokeAsync(client, pub.ClientId, issued.AccessToken, "access_token");

                r.VerifyEqual("access_token の失効 : HTTP 200", "200", ((int)revokedAt.StatusCode).ToString());

                JsonResponse after = await client.UserInfoAsync(issued.AccessToken);

                r.Verify("失効させた後の /userinfo : 受けない", !PublicClientRevocationTests.UserInfoAccepted(after),
                    "受けない", PublicClientRevocationTests.UserInfoAccepted(after) ? "**受けた**" : "受けない");

                r.Step("(3) client_id だけで refresh_token を失効させる");

                JsonResponse revokedRt = await PublicClientRevocationTests.RevokeAsync(client, pub.ClientId, issued.RefreshToken, "refresh_token");

                r.VerifyEqual("refresh_token の失効 : HTTP 200", "200", ((int)revokedRt.StatusCode).ToString());

                r.Step("(4) 失効させた refresh_token で更新する");

                JsonResponse refreshed = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "refresh_token" },
                    { "refresh_token", issued.RefreshToken },
                    { "client_id", pub.ClientId }
                });

                r.VerifyEqual("失効させた後の更新 : invalid_grant", "invalid_grant", refreshed.Error ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region RT-508.2

        /// <summary>RT-508.2 ほかのクライアントのトークンは失効できず、/introspect は開かず、秘密を持つクライアントは秘密が要る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50802_ほかのクライアントのトークンは失効できず照会は開かない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-508.2",
                    "**秘密を持たないクライアントも、ほかのクライアントに出したトークンは失効できない（`invalid_grant`。持ち主のトークンは使える）。`/introspect` は `client_id` だけでは受けない（`invalid_client`）。秘密を持つクライアントは、秘密なしでは失効できない（`invalid_client`）**",
                    "**RFC 7009 §2.1 は、トークンが要求したクライアントに出したものかを確かめることを求める**（#196）。"
                    + "**`/introspect` は資源サーバの口で、RFC 7662 §2.1 は何らかの認可を求める**（#508 は開かない）。"
                    + "**秘密を持つクライアントは、RFC 6749 §2.3 の認証ができるので、従来どおり求める**（RFC 7009 §2.1）。",
                    "RFC 7009 §2.1 / RFC 7662 §2.1 / RFC 6749 §5.2 / #508");

                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);
                ClientRegistration otherPub = Flows.Registration(client, KnownClients.AuthenticationDevice);
                ClientRegistration confidential = Flows.Registration(client, KnownClients.TestClient);

                r.Target("POST /revoke・/introspect（秘密を持たない " + KnownClients.AuthenticationDeviceWeb + "・" + KnownClients.AuthenticationDevice
                    + "、秘密を持つ " + KnownClients.TestClient + "）");

                r.Step("(1) 秘密を持たないクライアントの refresh_token を受け取る");

                JsonResponse issued = await PublicClientRevocationTests.ExchangeAsync(client, pub);

                Skip.If(string.IsNullOrEmpty(issued.RefreshToken), "この配備は refresh_token を返していません（EnableRefreshToken）。");

                r.Step("(2) ほかの秘密を持たないクライアントの client_id で、その refresh_token を失効させる");

                JsonResponse stolen = await PublicClientRevocationTests.RevokeAsync(client, otherPub.ClientId, issued.RefreshToken, "refresh_token");

                r.VerifyEqual("ほかのクライアント : HTTP 400", "400", ((int)stolen.StatusCode).ToString());
                r.VerifyEqual("ほかのクライアント : invalid_grant", "invalid_grant", stolen.Error ?? "（無い）");

                r.Step("(3) 持ち主が、同じ refresh_token で更新する（失効していない）");

                JsonResponse owner = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "refresh_token" },
                    { "refresh_token", issued.RefreshToken },
                    { "client_id", pub.ClientId }
                });

                r.VerifyEqual("持ち主の更新 : HTTP 200", "200", ((int)owner.StatusCode).ToString());

                r.Step("(4) 秘密を持たないクライアントの client_id だけで /introspect に出す");

                JsonResponse introspected = await client.IntrospectAsync(new Dictionary<string, string>()
                {
                    { "token", owner.AccessToken ?? issued.AccessToken },
                    { "client_id", pub.ClientId }
                });

                r.VerifyEqual("/introspect : HTTP 401", "401", ((int)introspected.StatusCode).ToString());
                r.VerifyEqual("/introspect : invalid_client", "invalid_client", introspected.Error ?? "（無い）");

                r.Step("(5) 秘密を持つクライアントが、秘密を付けずに自分の refresh_token を失効させる");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.TestClient);

                Assert.False(string.IsNullOrEmpty(token.RefreshToken), "前提: refresh_token が返ること（" + token.ToString() + "）");

                JsonResponse noSecret = await PublicClientRevocationTests.RevokeAsync(client, confidential.ClientId, token.RefreshToken, "refresh_token");

                r.VerifyEqual("秘密を持つクライアント・秘密なし : HTTP 401", "401", ((int)noSecret.StatusCode).ToString());
                r.VerifyEqual("秘密を持つクライアント・秘密なし : invalid_client", "invalid_client", noSecret.Error ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>/userinfo がユーザ情報を返したか</summary>
        /// <param name="res">/userinfo の応答</param>
        /// <returns>返したら true</returns>
        private static bool UserInfoAccepted(JsonResponse res)
        {
            return res.IsJson && res.KindOf("sub") != JsonValueKind.Undefined;
        }

        /// <summary>PKCE（S256）で認可コードを取り、client_id と code_verifier だけで引き換える</summary>
        /// <param name="client">IdPClient（サインイン済み）</param>
        /// <param name="reg">秘密を持たないクライアント</param>
        /// <returns>応答</returns>
        private static async Task<JsonResponse> ExchangeAsync(IdPClient client, ClientRegistration reg)
        {
            AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                client, reg, "openid email", "state-rt508", "nonce-rt508", reg.RedirectUri,
                new Dictionary<string, string>()
                {
                    { "code_challenge", PublicClientRevocationTests.Challenge },
                    { "code_challenge_method", "S256" }
                });

            Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが取得できること（" + authz.ToString() + "）");

            return await client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "authorization_code" },
                { "code", authz.Code },
                { "client_id", reg.ClientId },
                { "code_verifier", PublicClientRevocationTests.Verifier },
                { "redirect_uri", reg.RedirectUri }
            });
        }

        /// <summary>client_id だけで（client_secret を送らずに）失効させる</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="token">失効させるトークン</param>
        /// <param name="tokenTypeHint">token_type_hint</param>
        /// <returns>応答</returns>
        private static Task<JsonResponse> RevokeAsync(IdPClient client, string clientId, string token, string tokenTypeHint)
        {
            return client.RevokeAsync(new Dictionary<string, string>()
            {
                { "token", token },
                { "token_type_hint", tokenTypeHint },
                { "client_id", clientId }
            });
        }

        #endregion
    }
}
