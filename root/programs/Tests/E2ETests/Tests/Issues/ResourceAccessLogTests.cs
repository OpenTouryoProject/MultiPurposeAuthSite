//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
#endregion

//**********************************************************************************
//* クラス名        ：ResourceAccessLogTests
//* クラス日本語名  ：RT-613 資源サーバの ACCESS ログに、トークンの利用者の名前と送信元が出る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/22  玄人 幸道         新規（#613）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-613. 資源サーバ（`OAuth2ResourceServerController`）の ACCESS ログに、トークンの利用者の名前と送信元が出る（#613）。
    /// </summary>
    /// <remarks>
    /// **以前は、Open棟梁 の基盤（`MyBaseAsyncApiController`）の Bearer の確かめに任せていた。** 基盤は期待する `aud` を
    /// `OAuth2AndOidcClientID`（MPAS では ID 連携で上流に登録した MPAS の client_id）から読むので、MPAS が RP に出すトークンは通らず、
    /// **ログの利用者の名前はいつも「未認証」だった**（#612）。**MPAS の属性 `ResourceAccessLogIdentity` が、#544 の判定で引いた利用者を渡す。**
    ///
    /// **サイトのログのファイルを読む**ので、**既定の配置（`C:\root\files\resource\MultiPurposeAuthSite\Log`）に今日のファイルが在るときだけ測る**
    /// （`UnreadableInput` と同じ。無ければ Skip）。**ほかのテストと同時に走る**ので、行は、このテストだけが使う名前で探す。
    /// </remarks>
    public class ResourceAccessLogTests : TargetTestBase
    {
        /// <summary>サイトのログの既定の置き場所（`SampleLogConf` の雛形）</summary>
        private const string DefaultLogDirectory = @"C:\root\files\resource\MultiPurposeAuthSite\Log";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ResourceAccessLogTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-613.1 利用者のトークンでは利用者の名前、クライアントだけのトークンでは「未認証」が、送信元とともに出る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT61301_資源サーバのACCESSログに利用者の名前と送信元が出る(string targetKey)
        {
            string logPath = ResourceAccessLogTests.TodaysAccessLog(targetKey);
            Skip.If(!File.Exists(logPath), "サイトの ACCESS ログが既定の配置に無いので測れません（" + logPath + "）。");

            //  **このテストだけが使う利用者**（ログの行を、ほかのテストと取り違えない）。
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt613_");

            using (IdPClient client = user.Client())
            {
                TestReport r = this.Report("RT-613.1",
                    "**資源サーバ（/TestResource）を呼ぶと、ACCESS ログに、利用者のトークンでは利用者の名前が、クライアントだけのトークンでは「未認証」が、送信元とともに出る**",
                    "**以前は、Open棟梁 の基盤の Bearer の確かめが MPAS のトークンを通さず、資源サーバの行の利用者の名前はいつも「未認証」だった**（基盤は期待する aud を、"
                    + "MPAS では ID 連携の上流向けの client_id である OAuth2AndOidcClientID から読む。#612）。"
                    + "**利用者は #544 の判定（UserOf）で引く**ので、**クライアントだけのトークンの sub を利用者の名前として出さない**（RFC 9700 §4.15.1）。",
                    "#613 / #544");

                r.Target("GET /TestResource → サイトの ACCESS ログ（" + Path.GetFileName(logPath) + "）");

                r.Step("(1) 使い捨ての利用者でサインインし、認可コード フローでトークンを取る");
                await client.SignInAsync();
                JsonResponse userToken = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample, "openid profile");
                Assert.False(string.IsNullOrEmpty(userToken.AccessToken),
                    "前提: 利用者のトークンが取れること（" + (userToken.Error ?? "") + "）");

                r.Step("(2) client_credentials のトークンを取る（sub はクライアントの識別の名前）");
                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                JsonResponse clientToken = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "client_credentials" },
                    { "scope", "profile" },
                    { "client_id", reg.ClientId },
                    { "client_secret", reg.ClientSecret }
                });
                Assert.False(string.IsNullOrEmpty(clientToken.AccessToken),
                    "前提: client_credentials のトークンが取れること（" + (clientToken.Error ?? "") + "）");

                JsonElement payload = Jwt.Payload(clientToken.AccessToken);
                string clientSub = payload.TryGetProperty("sub", out JsonElement sub) ? sub.GetString() : null;
                Assert.False(string.IsNullOrEmpty(clientSub), "前提: client_credentials のトークンに sub があること");

                r.Step("(3) 2 つのトークンで /TestResource を呼ぶ");
                HttpResponseMessage byUser = await client.GetAsync("/TestResource",
                    new Dictionary<string, string>() { { "Authorization", "Bearer " + userToken.AccessToken } });
                Assert.Equal(200, (int)byUser.StatusCode);

                HttpResponseMessage byClient = await client.GetAsync("/TestResource",
                    new Dictionary<string, string>() { { "Authorization", "Bearer " + clientToken.AccessToken } });
                Assert.Equal(200, (int)byClient.StatusCode);

                r.Step("(4) サイトの ACCESS ログの、資源サーバの /TestResource の行を読む");
                List<string[]> lines = ResourceAccessLogTests.ResourceLines(ResourceAccessLogTests.TodaysAccessLog(targetKey));

                //  行の形：[日時],[INFO ],[スレッド],,利用者の名前,送信元,----->,OAuth2ResourceServer,TestResource(OnActionExecuting)
                //  （ResourceLines が、利用者の名前・送信元・コントローラ・アクションの 4 つに切り出す）
                List<string[]> userLines = lines.Where(c => c[0] == user.UserName).ToList();

                r.Verify("利用者のトークンの行に、利用者の名前が出る（以前は「未認証」）",
                    userLines.Count > 0, "1 行以上", userLines.Count + " 行");

                r.Verify("その行に、送信元が出る",
                    userLines.Count > 0 && userLines.All(c => !string.IsNullOrEmpty(c[1])),
                    "空でない", string.Join(" / ", userLines.Select(c => "\"" + c[1] + "\"")));

                int clientLines = lines.Count(c => c[0] == clientSub);
                r.Verify("クライアントだけのトークンの sub は、利用者の名前として出ない（「未認証」）",
                    clientLines == 0, "0 行", clientLines + " 行（sub=" + clientSub + "）");

                r.Done();
            }
        }

        /// <summary>対象の、今日の ACCESS ログのパス</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>パス</returns>
        private static string TodaysAccessLog(string targetKey)
        {
            string name = (targetKey == "core" ? "ACCESS_Core." : "ACCESS.") + DateTime.Now.ToString("yyyy-MM-dd") + ".log";
            return Path.Combine(ResourceAccessLogTests.DefaultLogDirectory, name);
        }

        /// <summary>資源サーバの /TestResource の行から、利用者の名前・送信元・コントローラ・アクションを切り出して返す</summary>
        /// <param name="path">ログのパス</param>
        /// <returns>[利用者の名前, 送信元, コントローラ, アクション] の並び（無ければ空）</returns>
        /// <remarks>**日時の欄（`00:39:55,561`）にも `,` が入る**ので、**方向の欄（`----->`・`<-----`）を起点に読む**。</remarks>
        private static List<string[]> ResourceLines(string path)
        {
            List<string[]> result = new List<string[]>();

            if (!File.Exists(path))
            {
                return result;
            }

            //  **サイトが書いている最中のファイル**なので、共有で開く。
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (StreamReader reader = new StreamReader(fs))
            {
                string line;

                while ((line = reader.ReadLine()) != null)
                {
                    string[] c = line.Split(',');
                    int d = Array.FindIndex(c, x => x == "----->" || x == "<-----");

                    if (2 <= d && d + 2 < c.Length
                        && c[d + 1] == "OAuth2ResourceServer" && c[d + 2].StartsWith("TestResource("))
                    {
                        result.Add(new string[] { c[d - 2], c[d - 1], c[d + 1], c[d + 2] });
                    }
                }
            }

            return result;
        }
    }
}
