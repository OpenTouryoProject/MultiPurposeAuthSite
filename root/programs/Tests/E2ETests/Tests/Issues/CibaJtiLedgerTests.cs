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
//* クラス名        ：CibaJtiLedgerTests
//* クラス日本語名  ：RT-587 CIBA の署名した要求の使い切り（一度の書き込み・クライアントごと）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#587）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-587. CIBA の署名した要求（`/ciba_authz` の `request`）を、使い切りの記録の汎用の表で 1 回だけ使わせる（#587）。
    /// </summary>
    /// <remarks>
    /// **以前は Request Object のストアに相乗りし、読んでから書いていた**ので、同時に届いた同じ要求が両方とも通りえた。
    /// **鍵は `jti` だけ**だったので、ほかのクライアントが同じ `jti` を先に使うと、塞げた。
    /// **既定の login_hint は存在しない利用者**なので、使い切りの確かめを通った要求は `unknown_user_id`、通らなかった要求は `invalid_request` になる（`RT-234.3` と同じ見分け方。通知は出さない）。
    /// **記録を持つ長さ**（要求の `exp` まで）は、単体テスト `CibaJtiLedgerTests` が測る。
    /// </remarks>
    public class CibaJtiLedgerTests : TargetTestBase
    {
        /// <summary>同時に送る数</summary>
        private const int Concurrency = 8;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CibaJtiLedgerTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-587.1 同時に送った同じ要求は、1 つだけ通る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT58701_同時に送った同じ要求は1つだけ通る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-587.1",
                    "まったく同じ署名した要求を同時に送ると、使い切りの確かめを通るのは 1 つだけ",
                    "**CIBA Core §7.1.1 は jti を、署名した認証要求の一意な識別子とする。** "
                    + "**以前は記録を読んでから書いていた**ので、同時に届いた同じ要求が、どれも「まだ使われていない」と判定されえた"
                    + "（通った要求の数だけ、利用者に通知が届く）。**一度の書き込みで決め、記録できた 1 つだけを通す**。",
                    "CIBA Core §7.1.1 / #587");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("client_name=" + KnownClients.FapiCibaClient
                    + "（既定の login_hint ＝ 存在しない利用者。同時に " + Concurrency.ToString() + " 本）");

                r.Step("(1) 1 つの署名した要求を作り、同時に " + Concurrency.ToString() + " 本送る（client_assertion はそれぞれ新しく作る）");

                string jws = await RequestObjectBuilder.CreateCibaAsync(
                    client, reg.ClientId, new Dictionary<string, object>());

                JsonResponse[] responses = await Task.WhenAll(Enumerable.Range(0, Concurrency).Select(_ =>
                    client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
                    {
                        { "request", jws }
                    }, reg.ClientId)));

                int passed = responses.Count(x => x.Error == "unknown_user_id");
                int refused = responses.Count(x => x.Error == "invalid_request");

                r.Observe("応答のエラーの内訳", string.Join(" / ",
                    responses.GroupBy(x => x.Error ?? "（無し）").OrderBy(g => g.Key)
                        .Select(g => g.Key + " × " + g.Count().ToString())));

                r.VerifyEqual("使い切りの確かめを通った（unknown_user_id）のは 1 本", "1", passed.ToString());

                r.VerifyEqual("ほかは使用済みとして断られる（invalid_request）",
                    (Concurrency - 1).ToString(), refused.ToString());

                r.Done();
            }
        }

        /// <summary>RT-587.2 ほかのクライアントが同じ jti を使っても、塞がれない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT58702_ほかのクライアントの同じjtiでは塞がれない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-587.2",
                    "あるクライアントが使った jti を、ほかのクライアントが自分の要求に使っても断られず、同じクライアントの 2 回目は断られる",
                    "**jti の値はクライアントが決める。** **以前は jti だけを記録の鍵にしていた**ので、"
                    + "ほかのクライアントが同じ値を先に使うと、そのクライアントの要求を断らせられた。"
                    + "**記録の鍵を iss と jti の組にする**（client_assertion・DPoP の証明の記録と同じ考え方）。",
                    "CIBA Core §7.1.1 / #587");

                ClientRegistration first = Flows.Registration(client, KnownClients.FapiCibaClient);
                ClientRegistration second = Flows.InjectedRegistration(client, KnownClients.TestClient4_4);
                string jti = "e2e-587-" + Guid.NewGuid().ToString("N");

                r.Target("client_name=" + KnownClients.FapiCibaClient + " と " + KnownClients.TestClient4_4
                    + "（どちらも fapi_ciba・private_key_jwt（ES256）。同じ jti）");

                r.Step("(1) " + KnownClients.FapiCibaClient + " が、その jti の要求を送る");

                JsonResponse a = await CibaJtiLedgerTests.SendAsync(client, first, jti);

                r.VerifyEqual("(1) 通る（unknown_user_id）", "unknown_user_id", a.Error ?? "（無し）");

                r.Step("(2) " + KnownClients.TestClient4_4 + " が、同じ jti の自分の要求を送る");

                JsonResponse b = await CibaJtiLedgerTests.SendAsync(client, second, jti);

                r.VerifyEqual("(2) 塞がれずに通る（unknown_user_id）", "unknown_user_id", b.Error ?? "（無し）");

                r.Step("(3) " + KnownClients.TestClient4_4 + " が、同じ jti の要求をもう一度送る（新しく署名し直す）");

                JsonResponse c = await CibaJtiLedgerTests.SendAsync(client, second, jti);

                r.VerifyEqual("(3) 使用済みとして断られる（invalid_request）", "invalid_request", c.Error ?? "（無し）");

                r.Done();
            }
        }

        /// <summary>指定の jti で署名した要求を作り、client_assertion で送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">CIBA のクライアント</param>
        /// <param name="jti">jti</param>
        /// <returns>応答</returns>
        private static async Task<JsonResponse> SendAsync(IdPClient client, ClientRegistration reg, string jti)
        {
            string jws = await RequestObjectBuilder.CreateCibaAsync(
                client, reg.ClientId, new Dictionary<string, object>()
                {
                    { "jti", jti }
                });

            return await client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
            {
                { "request", jws }
            }, reg.ClientId);
        }
    }
}
