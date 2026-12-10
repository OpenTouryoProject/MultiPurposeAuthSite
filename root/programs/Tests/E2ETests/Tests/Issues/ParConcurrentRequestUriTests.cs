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
//* クラス名        ：ParConcurrentRequestUriTests
//* クラス日本語名  ：RT-520 同じ request_uri の認可要求を同時に送っても、認可コードは 1 回しか出ない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#520。#483 で書いた RT-483.1 を回帰テストにした。Hybrid・Implicit の RT-520.2・.3 も足した）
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
    /// RT-520. **PAR に預けた同じ request_uri の認可要求を同時に送っても、認可コードは 1 回しか出ない**（#520）。
    /// </summary>
    /// <remarks>
    /// **預けた要求は、認可応答を作り終えた時点で消す**（1 回の認可の中で何度も読むので、先に消せない。#188）。
    /// **以前は、消せたかを見ていなかった**ので、**同時に読めた要求がどれも認可コードを作った**（net10.0 版で 10 回のうち 5〜8 回）。
    /// net48 版は、同じセッションの要求を 1 つずつ処理するので、起きていなかった（推測）。
    ///
    /// **使い切りの判定はストアの書き込みに依る**ので、`mem` だけでなく 3 方言の DB でも回す。
    /// </remarks>
    public class ParConcurrentRequestUriTests : TargetTestBase
    {
        /// <summary>同時に送る数</summary>
        private const int Concurrency = 10;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ParConcurrentRequestUriTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-520.1 PAR の同じ request_uri を同時に送っても、認可コードは 1 回しか出ない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public Task RT52001_同じrequest_uriを同時に送っても認可コードは1回(string targetKey)
        {
            return this.RunAsync(targetKey, "RT-520.1", "code", "認可コード");
        }

        /// <summary>RT-520.2 Hybrid（code id_token）でも、コード・トークンは 1 回しか出ない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public Task RT52002_Hybridでも同時の要求にコードとトークンは1回(string targetKey)
        {
            return this.RunAsync(targetKey, "RT-520.2", "code id_token", "認可コード・id_token");
        }

        /// <summary>RT-520.3 Implicit（id_token token）でも、トークンは 1 回しか出ない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public Task RT52003_Implicitでも同時の要求にトークンは1回(string targetKey)
        {
            return this.RunAsync(targetKey, "RT-520.3", "id_token token", "id_token・access_token");
        }

        /// <summary>PAR に預けた同じ request_uri で、認可要求を同時に送り、応答を数える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="id">テストの識別子</param>
        /// <param name="responseType">response_type</param>
        /// <param name="what">返るもの（報告の文面）</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **使い切りの判定（`ConsumeRequestObject`）は 1 か所だが、呼ぶのは Code・Hybrid・Implicit の応答を作る 3 か所**なので、3 つとも通す
        /// （別モデルのレビューの指摘）。Hybrid と Implicit はフラグメントで返る（redirect_uri は `RedirectUriToken`）。
        /// </remarks>
        private async Task RunAsync(string targetKey, string id, string responseType, string what)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report(id,
                    "**PAR に預けた同じ request_uri（response_type=" + responseType + "）で、認可要求を同時に送っても、" + what + "を返すのは 1 つだけ。ほかは、使い切った request_uri と同じく invalid_request_uri のエラー画面になる**",
                    "**PAR の request_uri は 1 回しか使えない**（RFC 9126 §4・§7.3）。"
                    + "**以前は、使い切るときに消せたかを見ていなかった**ので、**同時に読めた要求がどれも応答を作った**（#520）。"
                    + "**消せた 1 つだけが、認可応答を返す**（#332 と同じ形）。",
                    "RFC 9126 §4・§7.3 / #520");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);
                string redirectUri = (responseType == "code") ? reg.RedirectUri : reg.RedirectUriToken;

                r.Target("GET /authorize（client_id と、PAR の同じ request_uri。response_type=" + responseType + "。同時に " + Concurrency + " 回。client_name=" + KnownClients.TestClient + "）");

                r.Step("(1) 前提：同意を記録する（同意の画面を挟まずに応答が返るようにする）");

                AuthZResponse consent = await Flows.AuthorizeCodeAsync(
                    client, reg, "openid email", "state-rt520-0", "nonce-rt520-0", reg.RedirectUri);

                Assert.False(string.IsNullOrEmpty(consent.Code), "前提: 認可コードが返ること（" + consent.ToString() + "）");

                r.Step("(2) PAR に prompt=none の要求を預け、request_uri を受け取る");

                string requestUri = await ParConcurrentRequestUriTests.PushAsync(client, reg, responseType, redirectUri);

                r.Step("(3) 同じ request_uri で、同時に " + Concurrency + " 回 認可要求を送る");

                AuthZResponse[] results = await Task.WhenAll(Enumerable.Range(0, Concurrency)
                    .Select(_ => ParRequestUriReuseTests.AuthorizeAsync(client, reg, requestUri)));

                Func<AuthZResponse, bool> issued = x => !string.IsNullOrEmpty(x.Code)
                    || !string.IsNullOrEmpty(x.Get("id_token")) || !string.IsNullOrEmpty(x.Get("access_token"));

                string breakdown = string.Join(", ", results
                    .Where(x => !issued(x))
                    .Select(x => x.Redirected
                        ? "HTTP " + (int)x.StatusCode + " " + (x.Error ?? "（error なし）")
                        : "HTTP " + (int)x.StatusCode + ((x.Body ?? "").Contains("invalid_request_uri") ? " invalid_request_uri の画面" : " 画面"))
                    .GroupBy(x => x)
                    .Select(g => g.Key + " × " + g.Count()));

                int count = results.Count(issued);

                r.Verify("**" + what + "を返したのは 1 つだけ**", count == 1, "1", count + "（ほか：" + breakdown + "）");

                int refused = results.Count(x => !issued(x) && !x.Redirected
                    && (x.Body ?? "").Contains("text-danger") && (x.Body ?? "").Contains("invalid_request_uri"));

                r.Verify("**ほかは invalid_request_uri のエラー画面になる**（RP へ返さない。500 にならない）", refused == Concurrency - 1,
                    (Concurrency - 1).ToString(), refused + "（" + breakdown + "）");

                r.Done();
            }
        }

        /// <summary>PAR に、response_type と redirect_uri を指定した prompt=none の要求を預ける</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="responseType">response_type</param>
        /// <param name="redirectUri">redirect_uri</param>
        /// <returns>request_uri</returns>
        private static async Task<string> PushAsync(IdPClient client, ClientRegistration reg, string responseType, string redirectUri)
        {
            JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");
            string endpoint = discovery.String("pushed_authorization_request_endpoint");

            Assert.False(string.IsNullOrEmpty(endpoint), "前提: PAR の口が広告されていること");

            JsonResponse par = await client.PostJsonWithBasicAuthAsync(
                client.ToLocalUrl(endpoint),
                new Dictionary<string, string>()
                {
                    { "response_type", responseType },
                    { "redirect_uri", redirectUri },
                    { "scope", "openid email" },
                    { "state", "state-rt520" },
                    { "nonce", "nonce-rt520-" + Guid.NewGuid().ToString("N") },
                    { "prompt", "none" }
                },
                reg.ClientId, reg.ClientSecret);

            string requestUri = par.String("request_uri");

            Assert.False(string.IsNullOrEmpty(requestUri),
                "前提: request_uri が返ること（HTTP " + (int)par.StatusCode + " / error=" + (par.Error ?? "なし") + "）");

            return requestUri;
        }
    }
}
