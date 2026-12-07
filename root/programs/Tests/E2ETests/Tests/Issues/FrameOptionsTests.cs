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
//* クラス名        ：FrameOptionsTests
//* クラス日本語名  ：RT-475 画面の応答に、枠への埋め込みを防ぐヘッダを付ける
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/05  玄人 幸道         新規（#475）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-475 画面の応答に、枠（`iframe`）への埋め込みを防ぐヘッダ（`X-Frame-Options`・CSP の `frame-ancestors`）を付ける（#475）。
    /// </summary>
    /// <remarks>
    /// **以前は、偽造防止の部品の既定に任せていた。** net10.0 版の部品は、**偽造防止の Cookie を新しく作った応答にだけ** `X-Frame-Options` を付けるので、
    /// **サインインの画面で Cookie ができた後の同意の画面には付いていなかった**（net48 版は、偽造防止のトークンを出す画面にだけ付いていた）。
    /// **両版とも、グローバルなフィルタ（`FrameOptionsFilter`）で、画面の応答すべてに付けるようにした。**
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-475.1`** | **同意の画面**（サインインの後）に付く |
    /// | **`RT-475.2`** | **ほかの画面**（管理画面・認可のエラー画面）にも付く |
    /// | **`RT-475.3`** | **form_post の応答の画面には付けない**（RP が枠の中で `prompt=none` を送って結果を受ける。`RT-457.3`） |
    ///
    /// サインインの画面は `RT-469.2` が測る。
    /// </remarks>
    public class FrameOptionsTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public FrameOptionsTests(ITestOutputHelper output) : base(output) { }

        #region RT-475.1

        /// <summary>RT-475.1 同意の画面に、枠への埋め込みを防ぐヘッダが付く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47501_同意の画面は枠に入れさせない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-475.1",
                    "**同意の画面**（サインインの後）に、`X-Frame-Options: SAMEORIGIN` と CSP の `frame-ancestors 'self'` が付く",
                    "**OP は、利用者とやり取りする画面で、クリックジャッキングを防ぐ**（OIDC Core 1.0 §3.1.2.3）。"
                    + "**以前は、net10.0 版の同意の画面に、どちらも付いていなかった**（偽造防止の部品が、Cookie を新しく作った応答にしか付けないため）。"
                    + "**ほかのサイトが同意の画面を枠に入れて、利用者に「許可」を押させる余地があった。**",
                    "OIDC Core 1.0 §3.1.2.3 / RFC 9700 §4.16 / #475");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("GET /authorize（サインイン済み。prompt=consent。client_name=" + KnownClients.MvcSample + "）");

                r.Step("(1) prompt=consent で認可を要求し、同意の画面を開く");

                HttpResponseMessage res = await client.GetAsync("/authorize?" + IdPClient.BuildQuery(
                    FrameOptionsTests.Parameters(reg, "state-rt47501", "consent", null)));
                string body = await res.Content.ReadAsStringAsync();

                bool consent = (int)res.StatusCode == 200 && body.Contains("submit.Grant");

                r.Verify("前提：同意の画面が出る", consent,
                    "HTTP 200 の同意の画面", consent ? "同意の画面" : "**HTTP " + (int)res.StatusCode + "**");

                Assert.True(consent, "前提: 同意の画面が出ること");

                FrameOptionsTests.VerifyDenied(r, "同意の画面", res);

                r.Done();
            }
        }

        #endregion

        #region RT-475.2

        /// <summary>RT-475.2 ほかの画面にも、枠への埋め込みを防ぐヘッダが付く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47502_ほかの画面も枠に入れさせない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-475.2",
                    "**ほかの画面**（管理画面・認可のエラー画面）にも、`X-Frame-Options: SAMEORIGIN` と CSP の `frame-ancestors 'self'` が付く",
                    "**付けるのは、画面ごとではなく、画面の応答すべてに掛かるグローバルなフィルタ**（`FrameOptionsFilter`）。"
                    + "**偽造防止のトークンを出さない画面にも付く**ことを、代表の画面で測る。",
                    "OIDC Core 1.0 §3.1.2.3 / #475");

                r.Target("GET /Manage/Index（サインイン済み）・GET /authorize（登録されていない client_id。エラー画面）");

                r.Step("(1) 管理画面");

                HttpResponseMessage manage = await client.GetAsync("/Manage/Index");

                r.VerifyEqual("前提：管理画面が出る", "200", ((int)manage.StatusCode).ToString());

                FrameOptionsTests.VerifyDenied(r, "管理画面", manage);

                r.Step("(2) 登録されていない client_id で認可を要求し、エラー画面を出す（redirect_uri へは返せない）");

                HttpResponseMessage error = await client.GetAsync("/authorize?" + IdPClient.BuildQuery(
                    new Dictionary<string, string>()
                    {
                        { "response_type", "code" },
                        { "client_id", "rt47502-unknown-client" },
                        { "scope", "openid" },
                        { "state", "state-rt47502" }
                    }));

                r.Verify("前提：エラー画面が出る（リダイレクトしない）", error.Headers.Location == null,
                    "リダイレクトしない", error.Headers.Location == null
                        ? "HTTP " + (int)error.StatusCode : "**" + error.Headers.Location + " へリダイレクト**");

                FrameOptionsTests.VerifyDenied(r, "認可のエラー画面", error);

                r.Done();
            }
        }

        #endregion

        #region RT-475.3

        /// <summary>RT-475.3 form_post の応答の画面には付けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47503_form_postの応答の画面は枠に入れてよい(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-475.3",
                    "**form_post の応答の画面**（`redirect_uri` へ自動で送る画面）には、`X-Frame-Options` も CSP の `frame-ancestors` も付けない",
                    "**RP は、枠の中で `prompt=none` を送り、この画面で結果を受け取る**（無音の認可。`RT-457.3`）。"
                    + "**付けると、別のサイトの RP の枠の中で、結果を受け取れなくなる。**"
                    + "**利用者が押すボタンが無く、自動で送るだけ**なので、クリックジャッキングは当たらない（#475 で決めた）。",
                    "#475（設計：FrameOptions の remarks。RT-457.3 の枠の中の prompt=none）");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("GET /authorize（サインイン済み。response_mode=form_post。client_name=" + KnownClients.MvcSample + "）");

                r.Step("(1) response_mode=form_post で認可を要求する");

                HttpResponseMessage res = await client.GetAsync("/authorize?" + IdPClient.BuildQuery(
                    FrameOptionsTests.Parameters(reg, "state-rt47503", null, "form_post")));
                string body = await res.Content.ReadAsStringAsync();

                bool formPost = (int)res.StatusCode == 200
                    && reg.RedirectUri == Html.FormAttribute(body, "action")
                    && Html.HiddenInputs(body).ContainsKey("state");

                r.Verify("前提：form_post の応答の画面が出る（redirect_uri へ送るフォーム）", formPost,
                    "HTTP 200 の form_post の画面", formPost ? "form_post の画面" : "**HTTP " + (int)res.StatusCode + "**");

                Assert.True(formPost, "前提: form_post の応答の画面が出ること");

                string xfo = FrameOptionsTests.Header(res, "X-Frame-Options");
                string csp = FrameOptionsTests.Header(res, "Content-Security-Policy");

                r.VerifyEqual("X-Frame-Options を付けない", "（無し）", xfo ?? "（無し）");

                bool ancestors = csp != null && csp.IndexOf("frame-ancestors", StringComparison.OrdinalIgnoreCase) >= 0;

                r.Verify("CSP の frame-ancestors を付けない", !ancestors,
                    "frame-ancestors 無し", "Content-Security-Policy=" + (csp ?? "（無し）"));

                r.Done();
            }
        }

        #endregion

        /// <summary>認可要求のパラメタ</summary>
        private static Dictionary<string, string> Parameters(ClientRegistration reg, string state, string prompt, string responseMode)
        {
            Dictionary<string, string> q = new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid" },
                { "state", state },
                { "nonce", "nonce-" + state }
            };

            if (prompt != null)
            {
                q.Add("prompt", prompt);
            }

            if (responseMode != null)
            {
                q.Add("response_mode", responseMode);
            }

            return q;
        }

        /// <summary>応答のヘッダ（複数なら「,」でつなぐ。無ければ null）</summary>
        private static string Header(HttpResponseMessage res, string name)
        {
            return res.Headers.TryGetValues(name, out IEnumerable<string> values) ? string.Join(",", values) : null;
        }

        /// <summary>`X-Frame-Options: SAMEORIGIN`（1 つだけ）と CSP の `frame-ancestors 'self'` を確かめる</summary>
        private static void VerifyDenied(TestReport r, string what, HttpResponseMessage res)
        {
            //  **2 つ付くと、ブラウザによっては無視する**（net48 の偽造防止の部品は `AddHeader` で足す）ので、1 つであることも見る。
            string xfo = FrameOptionsTests.Header(res, "X-Frame-Options");

            r.VerifyEqual(what + "：X-Frame-Options", "SAMEORIGIN", xfo ?? "（無し）");

            string csp = FrameOptionsTests.Header(res, "Content-Security-Policy");

            bool self = csp != null && csp.Split(';').Select(d => d.Trim())
                .Any(d => d.Equals("frame-ancestors 'self'", StringComparison.OrdinalIgnoreCase));

            r.Verify(what + "：CSP の frame-ancestors 'self'", self,
                "frame-ancestors 'self'", "Content-Security-Policy=" + (csp ?? "（無し）"));
        }
    }
}
