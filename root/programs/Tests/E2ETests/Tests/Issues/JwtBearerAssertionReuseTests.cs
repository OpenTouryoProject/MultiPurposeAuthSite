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
//* クラス名        ：JwtBearerAssertionReuseTests
//* クラス日本語名  ：RT-550 JWT Bearer のグラントの assertion の使い切り
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#550）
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
    /// RT-550. JWT Bearer のグラントの assertion を、jti が在れば client_assertion と同じ記録で 1 回だけ使わせる（#550）。
    /// </summary>
    public class JwtBearerAssertionReuseTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public JwtBearerAssertionReuseTests(ITestOutputHelper output) : base(output) { }

        /// <summary>assertion を示してトークンを要求する</summary>
        private static Task<JsonResponse> GrantAsync(IdPClient client, string assertion)
        {
            return client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", JwtBearerAssertion.GrantType },
                { "assertion", assertion }
            });
        }

        /// <summary>RT-550.1 クライアント認証に使った client_assertion を、グラントの assertion として断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT55001_使ったclient_assertionをグラントで断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-550.1",
                    "**クライアント認証に使った client_assertion を、JWT Bearer のグラントの assertion として送ると `invalid_grant` で断る。逆の順でも、同じ assertion の 2 回目も断る**",
                    "**以前はグラントの口が使い切りの記録を見ず、`exp` まで何度でもトークンを出した。** "
                    + "2 つの JWT は同じ鍵・同じ iss・sub で見分けられないので、`iss` と `jti` の組の記録を共有する。",
                    "RFC 8725 §2.8 / OIDC Core 1.0 §9 / #550");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /revoke・POST /token（grant_type=jwt-bearer。client_name=" + KnownClients.TestClient_24 + "）");

                r.Step("(1) client_assertion で /revoke を呼び、同じ JWT をグラントに送る");
                string a1 = ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, Guid.NewGuid().ToString("N"));
                JsonResponse revoke = await ClientAssertionReplayTests.RevokeAsync(client, a1);
                r.VerifyEqual("認証が通る（HTTP 200）", "200", ((int)revoke.StatusCode).ToString());
                JsonResponse grant1 = await GrantAsync(client, a1);
                r.VerifyEqual("グラントは invalid_grant", "invalid_grant", grant1.Error ?? (grant1.AccessToken != null ? "**access_token が出た**" : "なし"));

                r.Step("(2) 逆の順：新しい JWT をグラントに送り、同じ JWT をもう一度グラントに送り、client_assertion にも使う");
                string a2 = ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, Guid.NewGuid().ToString("N"));
                JsonResponse grant2 = await GrantAsync(client, a2);
                r.Verify("1 回目はトークンが出る", !string.IsNullOrEmpty(grant2.AccessToken), "access_token あり",
                    grant2.AccessToken != null ? "あり" : "なし（error=" + (grant2.Error ?? "なし") + "）");
                JsonResponse grant3 = await GrantAsync(client, a2);
                r.VerifyEqual("2 回目は invalid_grant", "invalid_grant", grant3.Error ?? (grant3.AccessToken != null ? "**access_token が出た**" : "なし"));
                JsonResponse revoke2 = await ClientAssertionReplayTests.RevokeAsync(client, a2);
                r.VerifyEqual("client_assertion は HTTP 401 ＋ invalid_client", "401 invalid_client",
                    ((int)revoke2.StatusCode).ToString() + " " + (revoke2.Error ?? "（無し）"));

                r.Step("(3) jti の無い assertion は、従来どおり 2 回とも受ける（RFC 7523 §3 は jti を MAY とする。人の判断）");
                string a3 = ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, null);
                JsonResponse noJti1 = await GrantAsync(client, a3);
                JsonResponse noJti2 = await GrantAsync(client, a3);
                //  **仕様ではなく人の判断の振る舞いなので、観測にする**（RFC 7523 §3 は jti を MAY とする。#550）。
                r.Observe("jti の無い assertion を 2 回送った結果",
                    (noJti1.AccessToken != null ? "あり" : "error=" + (noJti1.Error ?? "なし"))
                    + " / " + (noJti2.AccessToken != null ? "あり" : "error=" + (noJti2.Error ?? "なし")),
                    "jti が無ければ記録せずに受ける（人の判断。function.md）。");

                r.Done();
            }
        }

        /// <summary>RT-550.2 jti が文字列でない・空の assertion を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT55002_jtiが文字列でないassertionを断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-550.2",
                    "**JWT Bearer のグラントの assertion の `jti` が、在るのに文字列でない・空なら `invalid_grant` で断る**",
                    "**記録できない形の `jti` を通すと、使い切りを回り込める**（`jti` の無い assertion とは扱いを分ける）。",
                    "RFC 7519 §4.1.7 / RFC 8725 §2.8 / #550");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /token（grant_type=jwt-bearer。client_name=" + KnownClients.TestClient_24 + "）");

                foreach (object jti in new object[] { 123, "" })
                {
                    string label = jti is string ? "空文字列" : "整数";

                    r.Step("jti が" + label + "の assertion を送る（署名・iss・sub・aud は正しい）");

                    JsonResponse token = await GrantAsync(client,
                        ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, jti));

                    r.VerifyEqual("jti が" + label + "なら invalid_grant", "invalid_grant",
                        token.Error ?? (token.AccessToken != null ? "**access_token が出た**" : "なし"));
                }

                r.Done();
            }
        }
    }
}
