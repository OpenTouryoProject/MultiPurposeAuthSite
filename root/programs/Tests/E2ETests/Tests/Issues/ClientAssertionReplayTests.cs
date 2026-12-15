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
//* クラス名        ：ClientAssertionReplayTests
//* クラス日本語名  ：RT-472 クライアント認証の JWT（client_assertion）は 1 回だけ使える（OIDC Core 1.0 §9）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規（#472）
//*  2026/12/10  玄人 幸道         部品を internal にした（#483 の RT-483.* が使う）
//*  2026/12/15  玄人 幸道         remarks を、JWT Bearer のグラントにも当てるようにした #550 に合わせた
//*  2026/12/15  玄人 幸道         client_assertion を RS256 で署名するようにした（TestClient_24 の鍵の alg が RS256。RFC 8725 §3.1。#552）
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
    /// RT-472. **クライアント認証の JWT（`client_assertion`）は 1 回だけ使える**（OIDC Core 1.0 §9）。
    /// </summary>
    /// <remarks>
    /// **OIDC Core 1.0 §9**：「These tokens MUST only be used once」。`jti` は REQUIRED。
    /// **以前は `jti` を記録しておらず、同じ JWT で `exp` まで何度でも認証できた**（#294 で RFC 7523 §3 の MAY として見送っていた）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-472.1`** | **同じ JWT の 2 回目は `invalid_client`。別の口（`/introspect`）でも断る。新しい JWT なら通る**（クライアントを止めてはいない） |
    /// | **`RT-472.2`** | **`jti` が無い・文字列でない JWT は `invalid_client`。日付の形の `jti`・文字列の数字の `exp` は受ける**（日付に変えずに読む。`exp` は部品の検証と同じ読み方） |
    ///
    /// - **口は `/revoke`・`/introspect`**（`token` は無効な値。RFC 7009 §2.2・RFC 7662 §2.2 で、認証が通れば 200 を返す。状態を変えない）
    /// - クライアントは `TestClient_24`（normal・`private_key_jwt`。`RT-371.2` と同じ）
    /// - **JWT Bearer のグラントの `assertion` にも、`jti` が在れば同じ記録を当てる**（#550。`RT-550.1`。#472 では見送っていた）
    /// </remarks>
    public class ClientAssertionReplayTests : TargetTestBase
    {
        /// <summary>client_assertion_type（RFC 7523 §2.2）</summary>
        private const string JwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ClientAssertionReplayTests(ITestOutputHelper output) : base(output) { }

        #region RT-472.1

        /// <summary>RT-472.1 同じ client_assertion の 2 回目は断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47201_同じclient_assertionの2回目は断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-472.1",
                    "**一度クライアント認証に使った client_assertion は、`exp` の前でも、同じ口でも別の口でも `invalid_client` で断る。新しく作った client_assertion なら通る**",
                    "**OIDC Core 1.0 §9 は、`private_key_jwt` の JWT を 1 回だけ使うことを MUST で求める。**"
                    + "**以前は記録しておらず、漏れた JWT を `exp` まで使い回せた**（#294 で RFC 7523 §3 の MAY として見送っていた）。"
                    + "**記録は `iss` と `jti` の組で、口を問わない。**",
                    "OIDC Core 1.0 §9 / #472");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /revoke・POST /introspect（client_name=" + KnownClients.TestClient_24 + "。normal。private_key_jwt（RS256））");

                string assertion = ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, Guid.NewGuid().ToString("N"));

                r.Step("(1) client_assertion で /revoke を呼ぶ");

                JsonResponse first = await ClientAssertionReplayTests.RevokeAsync(client, assertion);

                r.VerifyEqual("1 回目は認証が通る（HTTP 200）", "200", ((int)first.StatusCode).ToString());

                r.Step("(2) 同じ client_assertion で、もう一度 /revoke を呼ぶ");

                JsonResponse second = await ClientAssertionReplayTests.RevokeAsync(client, assertion);

                r.VerifyEqual("HTTP 401 ＋ invalid_client", "401 invalid_client",
                    ((int)second.StatusCode).ToString() + " " + (second.Error ?? "（無し）"));

                r.Step("(3) 同じ client_assertion で /introspect を呼ぶ（別の口）");

                JsonResponse otherEndpoint = await client.IntrospectAsync(new Dictionary<string, string>()
                {
                    { "token", "not-a-token" },
                    { "client_assertion_type", ClientAssertionReplayTests.JwtBearerAssertionType },
                    { "client_assertion", assertion }
                });

                r.VerifyEqual("HTTP 401 ＋ invalid_client", "401 invalid_client",
                    ((int)otherEndpoint.StatusCode).ToString() + " " + (otherEndpoint.Error ?? "（無し）"));

                r.Step("(4) 対照：新しく作った client_assertion で /revoke を呼ぶ");

                JsonResponse fresh = await ClientAssertionReplayTests.RevokeAsync(client,
                    ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, Guid.NewGuid().ToString("N")));

                r.VerifyEqual("認証が通る（HTTP 200）", "200", ((int)fresh.StatusCode).ToString());

                r.Done();
            }
        }

        #endregion

        #region RT-472.2

        /// <summary>RT-472.2 jti が無い・文字列でない client_assertion は断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47202_jtiが無いclient_assertionは断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-472.2",
                    "**`jti` の無い・文字列でない client_assertion は `invalid_client` で断る。日付の形の `jti`、文字列の数字の `exp` は受ける**",
                    "**OIDC Core 1.0 §9 は `jti` を REQUIRED とする。`jti` が無ければ、1 回だけを確かめられない**（#472 で、断ると決めた）。"
                    + "**日付の形の文字列も `jti` として受ける**（既定の読み方は日付に変え、文字列として読めない。OpenTouryo#662・#403）。",
                    "OIDC Core 1.0 §9 / #472");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /revoke（client_name=" + KnownClients.TestClient_24 + "。normal。private_key_jwt（RS256））");

                r.Step("(1) jti の無い client_assertion");

                JsonResponse noJti = await ClientAssertionReplayTests.RevokeAsync(client,
                    ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, null));

                r.VerifyEqual("HTTP 401 ＋ invalid_client", "401 invalid_client",
                    ((int)noJti.StatusCode).ToString() + " " + (noJti.Error ?? "（無し）"));

                r.Step("(2) jti が数値の client_assertion");

                JsonResponse numberJti = await ClientAssertionReplayTests.RevokeAsync(client,
                    ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));

                r.VerifyEqual("HTTP 401 ＋ invalid_client", "401 invalid_client",
                    ((int)numberJti.StatusCode).ToString() + " " + (numberJti.Error ?? "（無し）"));

                r.Step("(3) 対照：jti が日付の形の文字列の client_assertion");

                JsonResponse dateJti = await ClientAssertionReplayTests.RevokeAsync(client,
                    ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer,
                        DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")));

                r.VerifyEqual("認証が通る（HTTP 200）", "200", ((int)dateJti.StatusCode).ToString());

                r.Step("(4) 対照：exp を文字列の数字で書いた client_assertion（Open棟梁 の JwtAssertion が作る形）");

                long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

                JsonResponse stringExp = await ClientAssertionReplayTests.RevokeAsync(client,
                    JwsSigner.SignRS256(client, new Dictionary<string, object>()
                    {
                        { "iss", reg.ClientId },
                        { "sub", reg.ClientId },
                        { "aud", issuer },
                        { "jti", Guid.NewGuid().ToString("N") },
                        { "iat", now.ToString() },
                        { "exp", (now + 300).ToString() }
                    }));

                r.VerifyEqual("認証が通る（HTTP 200）", "200", ((int)stringExp.StatusCode).ToString());

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>RS256 の client_assertion を作る</summary>
        /// <remarks>
        /// **使う登録（TestClient_24）の RSA の鍵は、JWK の alg が RS256** なので、RS256 で署名する
        /// （1 つの鍵は 1 つの alg でだけ使う。RFC 8725 §3.1。#552。以前は PS256 で署名していた）。
        /// </remarks>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="aud">aud（issuer）</param>
        /// <param name="jti">jti（null なら入れない）</param>
        /// <returns>client_assertion</returns>
        internal static string Assertion(IdPClient client, string clientId, string aud, object jti)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Dictionary<string, object> claims = new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", aud },
                { "iat", now },
                { "exp", now + 300 }
            };

            if (jti != null)
            {
                claims.Add("jti", jti);
            }

            return JwsSigner.SignRS256(client, claims);
        }

        /// <summary>client_assertion で /revoke を呼ぶ（token は無効な値。状態を変えない）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="assertion">client_assertion</param>
        /// <returns>応答</returns>
        internal static Task<JsonResponse> RevokeAsync(IdPClient client, string assertion)
        {
            return client.RevokeAsync(new Dictionary<string, string>()
            {
                { "token", "not-a-token" },
                { "client_assertion_type", ClientAssertionReplayTests.JwtBearerAssertionType },
                { "client_assertion", assertion }
            });
        }

        #endregion
    }
}