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
//* クラス名        ：AuthenticateBeforeErrorRedirectTests
//* クラス日本語名  ：RT-547 サインインしていない利用者の誤った認可要求は、redirect_uri へエラーを返す前に認証する
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#547）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-547 **サインインしていない利用者の誤った認可要求は、redirect_uri へエラーを返す前に、利用者を認証する**（#547）。
    /// </summary>
    /// <remarks>
    /// **以前は、`redirect_uri` を照合した後に断る確かめ（`max_age` の形・fapi1 の署名した Request Object の必須など）で、
    /// サインインしているかを見ずに、`redirect_uri` へエラーを返していた。**
    /// **登録した正しい `redirect_uri` と、わざと誤った要求で、利用者を RP（攻撃者）のサイトへ自動で送らせられた**（RFC 9700 §4.11.2）。
    /// **今は、サインインの画面へ送り、サインインの後に同じ確かめで断られたところで、`redirect_uri` へエラーを返す。**
    /// **`prompt=none` は除く**（UI を出せないので、すぐにエラーを返す）。
    ///
    /// **誤った要求は `max_age=abc`**（`redirect_uri` を照合した後に断り、`redirect_uri` へ `invalid_request` を返す。`RT-247.3`）。
    /// </remarks>
    public class AuthenticateBeforeErrorRedirectTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AuthenticateBeforeErrorRedirectTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-547.1 未サインインの誤った要求は、サインインの画面へ送り、サインインの後に redirect_uri へエラーを返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT54701_未サインインの誤った要求はサインインの後にエラーを返す(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            using (IdPClient silent = this.Client(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                TestReport r = this.Report("RT-547.1",
                    "サインインしていない利用者の誤った認可要求（`max_age=abc`）は、`redirect_uri` へエラーを返さず、サインインの画面へ送る。"
                    + "サインインの後に、`redirect_uri` へ `invalid_request` を返す。**`prompt=none` の誤った要求は、すぐに `redirect_uri` へエラーを返す**",
                    "**認可サーバは、利用者を認証してから `redirect_uri` へリダイレクトする（`prompt=none` を除く）**（RFC 9700 §4.11.2 の MUST）。"
                    + "**誤った要求は `redirect_uri` へ返す**（RFC 6749 §4.1.2.1）ので、その前に認証する。"
                    + "**以前は、サインインしているかを見ずに、`redirect_uri` へエラーを返していた**（#547）。",
                    "RFC 9700 §4.11.2 / RFC 6749 §4.1.2.1 / #547");

                r.Target(client.Target.DisplayName + " / client_name=" + KnownClients.TestClient + " / **サインインしていない**クライアント");

                r.Step("(1) サインインしないまま、max_age=abc の認可要求を送る");

                AuthZResponse first = await client.AuthorizeAsync(AuthenticateBeforeErrorRedirectTests.Parameters(reg, "state-rt5471", null));
                string to = first.Location ?? "";

                r.Verify("**redirect_uri へエラーを返さない**", !to.StartsWith(reg.RedirectUri, StringComparison.Ordinal),
                    reg.RedirectUri + " へ送らない", string.IsNullOrEmpty(to) ? "（Location 無し）" : to.Split('?')[0] + " / error=" + (first.Error ?? "無し"));

                r.Verify("サインインの画面へ送る", to.IndexOf("/Account/Login", StringComparison.OrdinalIgnoreCase) >= 0,
                    "/Account/Login へのリダイレクト", string.IsNullOrEmpty(to) ? "**リダイレクトしない**（" + first.ToString() + "）" : to.Split('?')[0]);

                Assert.True(first.Redirected, "前提: サインインの画面へ送られること（" + first.ToString() + "）");

                r.Step("(2) サインインの画面からサインインし（ReturnUrl で認可要求へ戻る）、戻った認可要求の応答を見る");

                string back = await client.SignInViaSignInPageAsync(first);

                r.Verify("サインインの後、同じ認可要求へ戻る", back.Contains("max_age=abc"),
                    "max_age=abc を持つ認可要求へ戻る", back.Split('?')[0]);

                AuthZResponse after = await IdPClient.ToAuthZResponseAsync(await client.GetAsync(back));

                r.Verify("サインインの後は、**redirect_uri へエラーを返す**", (after.Location ?? "").StartsWith(reg.RedirectUri, StringComparison.Ordinal),
                    reg.RedirectUri + " へ", after.ToString());

                r.VerifyEqual("エラーは invalid_request", "invalid_request", after.Error ?? "（無し）");

                r.VerifyEqual("state が返る", "state-rt5471", after.State ?? "（無し）");

                r.Verify("認可コードは発行されない", string.IsNullOrEmpty(after.Code),
                    "code なし", string.IsNullOrEmpty(after.Code) ? "なし" : "**発行された**");

                r.Step("(3) サインインしていない別のクライアントで、prompt=none の誤った要求を送る（すぐに redirect_uri へエラーを返す）");

                AuthZResponse none = await silent.AuthorizeAsync(AuthenticateBeforeErrorRedirectTests.Parameters(reg, "state-rt5471n", "none"));

                r.Verify("prompt=none は、**すぐに redirect_uri へエラーを返す**（サインインの画面へ送らない）",
                    (none.Location ?? "").StartsWith(reg.RedirectUri, StringComparison.Ordinal) && !string.IsNullOrEmpty(none.Error),
                    reg.RedirectUri + " へ、error を", none.ToString());

                r.Done();
            }
        }

        /// <summary>認可要求のパラメタ（max_age が数でない誤った要求）</summary>
        private static Dictionary<string, string> Parameters(ClientRegistration reg, string state, string prompt)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "max_age", "abc" },
                { "prompt", prompt }
            };
        }
    }
}
