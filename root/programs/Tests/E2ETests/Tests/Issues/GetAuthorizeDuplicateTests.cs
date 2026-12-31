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
//* クラス名        ：GetAuthorizeDuplicateTests
//* クラス日本語名  ：RT-630 GET の認可要求と同意の送信の、同じ名前のパラメタの重ね
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/30  玄人 幸道         新規（#630）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-630. GET の認可要求と同意の送信で、同じ名前のパラメタが 2 回あれば、RP へ返さずエラー画面にする（RFC 6749 §3.1。#630）。
    /// </summary>
    public class GetAuthorizeDuplicateTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public GetAuthorizeDuplicateTests(ITestOutputHelper output) : base(output) { }

        /// <summary>認可コードのフローの要求（パラメタは 1 回ずつ）</summary>
        private static Dictionary<string, string> CodeParameters(ClientRegistration reg, string state)
        {
            return new Dictionary<string, string>()
            {
                { "client_id", reg.ClientId },
                { "response_type", "code" },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid email" },
                { "state", state },
                { "nonce", "nonce-rt630" }
            };
        }

        /// <summary>クエリにする</summary>
        private static string Query(IEnumerable<KeyValuePair<string, string>> parameters)
        {
            return string.Join("&", parameters.Select(p => WebUtility.UrlEncode(p.Key) + "=" + WebUtility.UrlEncode(p.Value)));
        }

        /// <summary>RT-630.1 GET の認可要求で、同じ名前のパラメタが 2 回あれば、RP へ返さずエラー画面にする</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63001_GETの認可要求で同じ名前のパラメタが2回あればエラー画面(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                TestReport r = this.Report("RT-630.1",
                    "**GET の認可要求で、同じ名前のパラメタ（client_id・state・scope・response_type・code_challenge・request_uri・nonce）が 2 回あれば、名前の大文字小文字だけが違う重ね（state と STATE）も、RP へ返さず（Location が無い）エラー画面になる。1 回ずつなら認可コードを返す**",
                    "**以前は GET の口だけ重ねを断らず、先頭の値で続けていた**（POST の口は #359 で断る）。"
                    + "**どちらの値を使うかが読む側で違いうる**ので、`redirect_uri` を確かめる前に断り、RP へは返さない。",
                    "RFC 6749 §3.1 / RFC 6749 §4.1.2.1 / #630");

                r.Target("GET /authorize（client_name=" + KnownClients.MvcSample + "）");

                r.Step("(1) 対照：パラメタが 1 回ずつの要求は、認可コードを返す");

                AuthZResponse normal = await IdPClient.ToAuthZResponseAsync(
                    await client.GetAsync("/authorize?" + Query(CodeParameters(reg, "state-rt6301"))));

                r.Verify("認可コードを返す", !string.IsNullOrEmpty(normal.Code),
                    "code あり", normal.ToString());

                Dictionary<string, string> extra = new Dictionary<string, string>()
                {
                    { "client_id", "rt6301-other-client" },
                    { "state", "state-rt6301-2" },
                    //  **大文字小文字だけが違う名前も重ねとして断る**（`NameValueCollection` の既定。POST の口と同じ。両版で揃うかを測る）
                    { "STATE", "state-rt6301-3" },
                    { "scope", "openid" },
                    { "response_type", "code" },
                    { "code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" },
                    { "request_uri", "urn:ietf:params:oauth:request_uri:rt6301" },
                    { "nonce", "nonce-rt630-2" }
                };

                foreach (KeyValuePair<string, string> dup in extra)
                {
                    r.Step("(2) " + dup.Key + " を 2 回付ける");

                    List<KeyValuePair<string, string>> parameters = CodeParameters(reg, "state-rt6301").ToList();

                    //  **元の要求に無い名前（code_challenge・request_uri）は、2 つ足す**（1 つだけでは重ねにならない）。
                    //    **大文字小文字を区別せずに見る**（STATE は、元の要求の state との重ねを測る）。
                    if (!parameters.Any(p => string.Equals(p.Key, dup.Key, StringComparison.OrdinalIgnoreCase)))
                    {
                        parameters.Add(new KeyValuePair<string, string>(dup.Key, dup.Value + "-1"));
                    }

                    parameters.Add(dup);

                    AuthZResponse res = await IdPClient.ToAuthZResponseAsync(
                        await client.GetAsync("/authorize?" + Query(parameters)));

                    r.Verify(dup.Key + " : RP へ返さない（Location が無い）", string.IsNullOrEmpty(res.Location),
                        "Location 無し", res.Location ?? "無し");
                    r.Verify(dup.Key + " : エラー画面になる", (res.Body ?? "").Contains("text-danger"),
                        "エラー画面", Html.Describe(res.Body));
                }

                r.Done();
            }
        }

        /// <summary>RT-630.2 同意の送信で、クエリに同じ名前のパラメタが 2 回あれば、エラー画面にする</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63002_同意の送信で同じ名前のパラメタが2回あればエラー画面(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_19);

                TestReport r = this.Report("RT-630.2",
                    "**同意の送信（`<認可の口>/consent`）の URL のクエリに、同じ名前のパラメタ（state）を足して許可を送ると、RP へ返さずエラー画面になる**",
                    "**同意の送信も、認可要求のクエリを URL から読み直す**ので、GET の口と同じく重ねを断る。",
                    "RFC 6749 §3.1 / #630");

                r.Target("POST /authorize/consent（client_name=" + KnownClients.TestClient_19 + "。同意画面が出る）");

                r.Step("(1) 同意画面を出す");

                AuthZResponse screen = await client.AuthorizeAsync(CodeParameters(reg, "state-rt6302"));

                Assert.True(screen.NeedsConsent, "前提: 同意画面が出ること（" + screen.ToString() + "）");

                r.Step("(2) 送信の URL に state を足して、許可（submit.Grant）を送る");

                HttpResponseMessage post = await client.PostFormAsync(
                    IdPClient.ConsentFormUrl(screen) + "&state=state-rt6302-2",
                    new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(screen.Body) },
                        { "submit.Grant", "Grant" }
                    });
                AuthZResponse res = await IdPClient.ToAuthZResponseAsync(post);

                r.Verify("RP へ返さない（Location が無い）", string.IsNullOrEmpty(res.Location),
                    "Location 無し", res.Location ?? "無し");
                r.Verify("エラー画面になる", (res.Body ?? "").Contains("text-danger"),
                    "エラー画面", Html.Describe(res.Body));

                r.Done();
            }
        }
    }
}
