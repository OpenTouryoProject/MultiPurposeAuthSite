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
//* クラス名        ：RequestObjectDepositLimitTests
//* クラス日本語名  ：RT-511 預ける要求の数の上限
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#511）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-511. **預ける口（PAR・`/ros`）は、期限の内に預かる要求の数に上限を持ち、超えたら `503` ＋ `Retry-After` で断る**（#511）。
    /// </summary>
    /// <remarks>
    /// **秘密を持たないクライアントの PAR は、認証なしで預けられる**（#507）ので、上限が無いと保管（`mem` ならプロセスのメモリ）を使い切らせられた。
    /// **上限は全体の件数**（設定 `RequestObjectMaxCount`。既定 10000 件）。
    ///
    /// **既定の通しでは Skip する。** **上限は全体に効く**ので、埋めると、期限（300 秒）まで、並行して走るほかのテストの PAR・`/ros` も断られる。
    /// **小さい上限（200 件以下）で単独で回して測る**（`14_TESTING.md`）。
    /// </remarks>
    public class RequestObjectDepositLimitTests : TargetTestBase
    {
        /// <summary>RFC 7636 附録 B の code_challenge（S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>測る上限の最大（これより多いと、埋めるのに時間がかかる）</summary>
        private const int MaxMeasurable = 200;

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public RequestObjectDepositLimitTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-511.1 預ける要求の数が上限に当たると、PAR と /ros は 503（Retry-After）で断り、外部の request_uri は temporarily_unavailable で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT51101_預ける要求の数が上限に当たるとPARとrosは503で断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                string configured = Environment.GetEnvironmentVariable("RequestObjectMaxCount");

                if (string.IsNullOrEmpty(configured))
                {
                    configured = client.Config.Get("RequestObjectMaxCount");
                }

                int max = 0;
                int.TryParse(configured ?? "", out max);

                Skip.If(max <= 0, "RequestObjectMaxCount が 0 か未設定です（上限なし、または既定の 10000 件）。");
                Skip.If(RequestObjectDepositLimitTests.MaxMeasurable < max,
                    "RequestObjectMaxCount が " + max + " 件で、埋めるには多すぎます（既定の通しでは測らない。単独で、"
                    + RequestObjectDepositLimitTests.MaxMeasurable + " 件以下にして回す）。");

                TestReport r = this.Report("RT-511.1",
                    "預ける要求の数が上限に当たると、PAR と /ros は 503（Retry-After）で断り、外部の request_uri は取りに行かずに temporarily_unavailable で断る",
                    "**秘密を持たないクライアントの PAR は認証なしで預けられる**（#507）。**預ける要求の数に上限が無く**、"
                    + "**保管（`mem` ならプロセスのメモリ）を使い切らせられた**。**期限の内の件数が上限に当たったら、預けずに `503` ＋ `Retry-After` で断る**"
                    + "（HTTP の層の断り。口ごとのレート制限の `429` と同じく本体は返さない）。",
                    "#511 / RFC 9110 §15.6.4（503 Service Unavailable）・§10.2.3（Retry-After）/ RFC 6749 §4.1.2.1（temporarily_unavailable）");

                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);

                r.Target("POST /par（" + KnownClients.AuthenticationDeviceWeb + "。client_id だけ）・POST /ros・GET /authorize（外部の request_uri。上限 " + max + " 件）");

                r.Step("(1) 秘密を持たないクライアントで、PAR に預け続ける（上限 ＋ 20 件まで）");

                Stopwatch watch = Stopwatch.StartNew();
                JsonResponse full = null;
                int accepted = 0;

                for (int i = 0; i < max + 20 && full == null; i++)
                {
                    JsonResponse res = await client.PostJsonAsync("/par", new Dictionary<string, string>()
                    {
                        { "client_id", pub.ClientId },
                        { "response_type", "code" },
                        { "redirect_uri", pub.RedirectUri },
                        { "scope", "openid" },
                        { "state", "rt5111-" + i },
                        { "nonce", "rt5111-" + i },
                        { "code_challenge", RequestObjectDepositLimitTests.Challenge },
                        { "code_challenge_method", "S256" }
                    });

                    if ((int)res.StatusCode == 503)
                    {
                        full = res;
                    }
                    else
                    {
                        Assert.True((int)res.StatusCode == 201,
                            "前提: 上限までは預けられること（" + (int)res.StatusCode + " " + res.Error + "）");
                        accepted++;
                    }
                }

                watch.Stop();

                string fill = "預けた " + accepted + " 件 / " + watch.Elapsed.TotalSeconds.ToString("0.0") + " 秒";

                r.Verify("PAR が 503 になる", full != null, "503",
                    full == null ? "**503 にならなかった**（" + fill + "）" : "503（" + fill + "）");

                Assert.NotNull(full);

                r.Verify("上限を超えて預けていない", accepted <= max, max + " 件以下", accepted + " 件");

                int seconds = 0;
                string retryAfter = full.Header("Retry-After");

                r.Verify("PAR の Retry-After（秒）",
                    int.TryParse(retryAfter ?? "", out seconds) && 0 < seconds && seconds <= 60,
                    "1 〜 60 秒", retryAfter ?? "（無し）");

                r.Step("(2) /ros も 503 で断る（本文を読む前に断る）");

                JsonResponse ros = await client.PostTextAsync("/ros", "rt5111");

                r.VerifyEqual("/ros の HTTP 503", "503", ((int)ros.StatusCode).ToString());

                retryAfter = ros.Header("Retry-After");

                r.Verify("/ros の Retry-After（秒）",
                    int.TryParse(retryAfter ?? "", out seconds) && 0 < seconds && seconds <= 60,
                    "1 〜 60 秒", retryAfter ?? "（無し）");

                r.Step("(3) 外部の request_uri を付けた認可要求は、取りに行かずに temporarily_unavailable のエラー画面で断る（RP へ返さない）");

                AuthZResponse external = await RequestUriTests.AuthorizeWithRequestUriAsync(
                    client, Flows.Registration(client, KnownClients.TestClient), "https://rp.example.com/request.jwt", "state-rt5111");

                RequestUriTests.VerifyRefused(r, external, "temporarily_unavailable");

                r.Note("**埋めた保管は、期限（既定 300 秒）まで空かない。** 続けて回すと、ほかのテストの PAR・`/ros` も 503 になる。");

                r.Done();
            }
        }
    }
}
