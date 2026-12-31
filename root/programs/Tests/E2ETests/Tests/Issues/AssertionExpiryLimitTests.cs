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
//* クラス名        ：AssertionExpiryLimitTests
//* クラス日本語名  ：RT-626 client_assertion・JWT Bearer の assertion の寿命の上限
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/30  玄人 幸道         新規（#626）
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
    /// RT-626. client_assertion・JWT Bearer の assertion の寿命（exp − 今）を 60 分までにする（#626）。
    /// </summary>
    public class AssertionExpiryLimitTests : TargetTestBase
    {
        /// <summary>10 年（秒）</summary>
        private const long TenYears = 10L * 365 * 24 * 60 * 60;

        /// <summary>59 分（秒）</summary>
        private const long FiftyNineMinutes = 59 * 60;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AssertionExpiryLimitTests(ITestOutputHelper output) : base(output) { }

        /// <summary>exp を今から lifetime 秒後にした JWT（iss・sub は client_id）を作る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="aud">aud（issuer）</param>
        /// <param name="lifetime">今から exp までの秒</param>
        /// <param name="withJti">jti を入れるか</param>
        /// <returns>JWS</returns>
        /// <param name="expAsString">exp を文字列の数字で書くか（Open棟梁 の `JwtAssertion.Create*` の形。#472）</param>
        private static string Assertion(IdPClient client, string clientId, string aud, long lifetime, bool withJti, bool expAsString = false)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Dictionary<string, object> claims = new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", aud },
                { "iat", now },
                { "exp", expAsString ? (object)(now + lifetime).ToString() : now + lifetime }
            };

            if (withJti)
            {
                claims.Add("jti", Guid.NewGuid().ToString("N"));
            }

            return JwsSigner.SignRS256(client, claims);
        }

        /// <summary>assertion を示してトークンを要求する</summary>
        private static Task<JsonResponse> GrantAsync(IdPClient client, string assertion)
        {
            return client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", JwtBearerAssertion.GrantType },
                { "assertion", assertion }
            });
        }

        /// <summary>RT-626.1 寿命が 60 分を超える client_assertion を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62601_寿命が60分を超えるclient_assertionを断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-626.1",
                    "**`exp` が今から 10 年後の client_assertion は HTTP 401 ＋ `invalid_client` で断り、59 分後のものは受ける**",
                    "**以前は `exp` に上限が無く、10 年後の `exp` も受け、使い切りの記録が `exp` まで溜まった。** "
                    + "上限は CIBA の署名した要求・FAPI の Request Object と同じ 60 分。",
                    "RFC 7523 §3 / #626");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /revoke（private_key_jwt。client_name=" + KnownClients.TestClient_24 + "）");

                r.Step("(1) exp が今から 10 年後の client_assertion で /revoke を呼ぶ");
                JsonResponse far = await ClientAssertionReplayTests.RevokeAsync(client,
                    AssertionExpiryLimitTests.Assertion(client, reg.ClientId, issuer, AssertionExpiryLimitTests.TenYears, true));
                r.VerifyEqual("HTTP 401 ＋ invalid_client", "401 invalid_client",
                    ((int)far.StatusCode).ToString() + " " + (far.Error ?? "（無し）"));

                r.Step("(2) exp が今から 59 分後の client_assertion で /revoke を呼ぶ");
                JsonResponse near = await ClientAssertionReplayTests.RevokeAsync(client,
                    AssertionExpiryLimitTests.Assertion(client, reg.ClientId, issuer, AssertionExpiryLimitTests.FiftyNineMinutes, true));
                r.VerifyEqual("認証が通る（HTTP 200）", "200", ((int)near.StatusCode).ToString());

                r.Step("(3) exp を文字列の数字で書いた client_assertion（Open棟梁 の部品の形）で、10 年後・59 分後を送る");
                JsonResponse farString = await ClientAssertionReplayTests.RevokeAsync(client,
                    AssertionExpiryLimitTests.Assertion(client, reg.ClientId, issuer, AssertionExpiryLimitTests.TenYears, true, true));
                r.VerifyEqual("10 年後は HTTP 401 ＋ invalid_client", "401 invalid_client",
                    ((int)farString.StatusCode).ToString() + " " + (farString.Error ?? "（無し）"));
                JsonResponse nearString = await ClientAssertionReplayTests.RevokeAsync(client,
                    AssertionExpiryLimitTests.Assertion(client, reg.ClientId, issuer, AssertionExpiryLimitTests.FiftyNineMinutes, true, true));
                r.VerifyEqual("59 分後は認証が通る（HTTP 200）", "200", ((int)nearString.StatusCode).ToString());

                r.Done();
            }
        }

        /// <summary>RT-626.2 寿命が 60 分を超える JWT Bearer の assertion を、jti の有無によらず断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62602_寿命が60分を超えるJWT_Bearerのassertionを断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-626.2",
                    "**`exp` が今から 10 年後の JWT Bearer の assertion は、`jti` の有無によらず `invalid_grant` で断り（理由は寿命）、59 分後のものはトークンを出す**",
                    "**`jti` の無い assertion は記録しないので、以前は `exp` まで何度でもトークンを出せた。** "
                    + "寿命は記録の前に確かめる。",
                    "RFC 7523 §3 / #626");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /token（grant_type=jwt-bearer。client_name=" + KnownClients.TestClient_24 + "）");

                foreach (bool withJti in new bool[] { true, false })
                {
                    string label = withJti ? "jti あり" : "jti なし";

                    r.Step("(" + label + ") exp が今から 10 年後の assertion を送る");
                    JsonResponse far = await AssertionExpiryLimitTests.GrantAsync(client,
                        AssertionExpiryLimitTests.Assertion(client, reg.ClientId, issuer, AssertionExpiryLimitTests.TenYears, withJti));
                    r.VerifyEqual("invalid_grant", "invalid_grant",
                        far.Error ?? (far.AccessToken != null ? "**access_token が出た**" : "なし"));
                    r.Verify("理由は寿命", (far.String("error_description") ?? "").Contains("too far in the future"),
                        "error_description に too far in the future", far.String("error_description") ?? "（無し）");

                    r.Step("(" + label + ") exp が今から 59 分後の assertion を送る");
                    JsonResponse near = await AssertionExpiryLimitTests.GrantAsync(client,
                        AssertionExpiryLimitTests.Assertion(client, reg.ClientId, issuer, AssertionExpiryLimitTests.FiftyNineMinutes, withJti));
                    r.Verify("トークンが出る", !string.IsNullOrEmpty(near.AccessToken), "access_token あり",
                        near.AccessToken != null ? "あり" : "なし（error=" + (near.Error ?? "なし") + "）");
                }

                r.Done();
            }
        }
    }
}
