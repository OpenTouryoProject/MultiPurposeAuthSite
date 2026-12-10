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
//* クラス名        ：StateTransitionTests
//* クラス日本語名  ：RT-483 状態遷移・並行（使い切りの値・ログアウトの連動）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#483。同時に 2 回の RT-483.2・.3。PAR の request_uri は仕様と合わず、起票した）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-483. **状態遷移・並行**（#483）。
    /// </summary>
    /// <remarks>
    /// **「状態 × 出来事」の表（`ANALYSIS-IdP.testcase.md` の 2.3 節）の、空いたマスを測る。**
    /// 既に在るマスは、それぞれの Issue の RT（`RT-332.*`・`RT-421.*`・`RT-188.*` など）が受け持つ。
    ///
    /// **同時に 2 回**は、同じ値の要求を同時に <see cref="Concurrency"/> 回送り、**通ったのがちょうど 1 つ**かを数える（`RT-332.*` と同じ形）。
    /// **使い切りの判定はストアの書き込みに依る**ので、`mem` だけでなく 3 方言の DB でも回す。
    /// </remarks>
    public class StateTransitionTests : TargetTestBase
    {
        /// <summary>同時に送る数</summary>
        private const int Concurrency = 10;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public StateTransitionTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-483.2・.3（同時に 2 回）

        /// <summary>RT-483.2 同じ client_assertion を同時に送っても、認証が通るのは 1 回だけ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48302_同じclient_assertionを同時に送っても認証は1回(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-483.2",
                    "**同じ client_assertion（同じ `jti`）でクライアント認証を同時に送っても、認証が通るのは 1 つだけ**",
                    "**`private_key_jwt` の JWT は 1 回しか使えない**（OIDC Core 1.0 §9 の MUST。#472 で `jti` を記録した）。"
                    + "**記録は、すべての確かめを終えてから書く**ので、"
                    + "**同時に来た要求の両方が「未使用」と読めて、両方が通る**ことがないかを測る。",
                    "OIDC Core 1.0 §9 / #483");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /revoke（同じ client_assertion で同時に " + Concurrency + " 回。client_name=" + KnownClients.TestClient_24 + "。private_key_jwt（PS256））");

                r.Step("(1) client_assertion を 1 つ作る");

                string assertion = ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, Guid.NewGuid().ToString("N"));

                r.Step("(2) 同じ client_assertion で、同時に " + Concurrency + " 回 /revoke を呼ぶ");

                JsonResponse[] results = await Task.WhenAll(Enumerable.Range(0, Concurrency)
                    .Select(_ => ClientAssertionReplayTests.RevokeAsync(client, assertion)));

                int passed = results.Count(x => (int)x.StatusCode == 200);

                StateTransitionTests.VerifyOnce(r, "認証が通った（HTTP 200）のは 1 つだけ", passed,
                    results.Where(x => (int)x.StatusCode != 200)
                        .Select(x => "HTTP " + (int)x.StatusCode + " " + (x.Error ?? "（error なし）")));

                r.Done();
            }
        }

        /// <summary>RT-483.3 同じ DPoP の証明を同時に送っても、通るのは 1 回だけ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48303_同じDPoPの証明を同時に送っても通るのは1回(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-483.3",
                    "**同じ DPoP の証明（同じ `jti`）を添えて `/userinfo` を同時に呼んでも、通るのは 1 つだけ**",
                    "**一度使った証明は、二度と通らない**（RFC 9449 §11.1。#311 で `jti` を記録した）。"
                    + "**検証に通った証明だけを記録する**ので、"
                    + "**同時に来た要求の両方が「未使用」と読めて、両方が通る**ことがないかを測る。",
                    "RFC 9449 §11.1 / #483");

                string userInfoEndpoint = await DPoPReplayTests.EndpointAsync(client, "userinfo_endpoint");

                r.Target("GET /userinfo（DPoP に縛った access_token と、同じ証明。同時に " + Concurrency + " 回）");

                r.Step("(1) DPoP に縛った access_token を得て、証明を 1 つ作る");

                string accessToken = await DPoPReplayTests.BoundTokenAsync(client);
                string proof = DPoPReplayTests.Proof(client, "GET", userInfoEndpoint, accessToken);

                r.Step("(2) 同じ証明で、同時に " + Concurrency + " 回 /userinfo を呼ぶ");

                HttpResponseMessage[] results = await Task.WhenAll(Enumerable.Range(0, Concurrency)
                    .Select(_ => DPoPReplayTests.UserInfoAsync(client, userInfoEndpoint, "DPoP " + accessToken, proof)));

                int passed = results.Count(x => (int)x.StatusCode == 200);

                StateTransitionTests.VerifyOnce(r, "通った（HTTP 200）のは 1 つだけ", passed,
                    results.Where(x => (int)x.StatusCode != 200).Select(x => "HTTP " + (int)x.StatusCode));

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>通ったのがちょうど 1 つかを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">確かめること</param>
        /// <param name="passed">通った数</param>
        /// <param name="others">通らなかった応答の要約</param>
        /// <remarks>**通らなかった応答の内訳を残す**（500 で落ちていないかも、ここで分かる）。</remarks>
        private static void VerifyOnce(TestReport r, string label, int passed, IEnumerable<string> others)
        {
            string breakdown = string.Join(", ", others.GroupBy(x => x).Select(g => g.Key + " × " + g.Count()));

            r.Verify("**" + label + "**", passed == 1, "1", passed + "（ほか：" + breakdown + "）");
        }

        #endregion
    }
}
