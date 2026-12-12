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
//* クラス名        ：SignInMissingIdentifierTests
//* クラス日本語名  ：利用者名・メアドの無いサインインの回帰テスト（#525）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規（#525）
//**********************************************************************************

using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-525. **利用者名・メアドの無いサインインの送信は、500 にせず、サインインの画面でエラーを出す**（#525）。
    /// </summary>
    /// <remarks>
    /// **`Email`（サインインでは「利用者名またはメアド」）に `[Required]` を付けない。**
    /// ID 連携・FIDO2 のサインインは、同じ画面の POST で `Email` を送らないか、任意の `login_hint` として送るため。
    /// **通常のサインイン（`submitButtonName=normal_signin`）の分岐だけで断る。**
    /// </remarks>
    public class SignInMissingIdentifierTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SignInMissingIdentifierTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-525.1 利用者名・メアドの無いサインインは、サインインの画面でエラーにする</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT52501_利用者名とメアドの無いサインインは画面でエラーにする(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-525.1",
                    "サインインの画面 : Email の欄の無い送信・空の Email・空白だけの Email を、正しいパスワードで送っても、Email もパスワードも空で送っても、500 にも例外のエラー画面にもならず、サインインの画面にサインイン失敗のエラーを出す。正しい Email なら入れる（対照）",
                    "**利用者名・メアドが無ければ、利用者を引かずに断る**（以前は null で `FindByNameAsync` を呼び、例外になっていた）。"
                    + "**パスワードは正しいものを送る**（断られた理由が Email だけであることを示すため）。",
                    "#525");

                string password = client.Config.Get("TestUserPWD");

                r.Target("POST /Account/Login（submitButtonName=normal_signin）");

                int n = 1;

                foreach (KeyValuePair<string, KeyValuePair<string, string>[]> value in new Dictionary<string, KeyValuePair<string, string>[]>()
                {
                    { "Email の欄が無い", new[] { P("Password", password) } },
                    { "Email が空", new[] { P("Email", ""), P("Password", password) } },
                    { "Email が空白だけ", new[] { P("Email", "   "), P("Password", password) } },
                    { "Email もパスワードも無い", new[] { P("Email", ""), P("Password", "") } }
                })
                {
                    r.Step("(" + n++ + ") " + value.Key);

                    HttpResponseMessage res = await LoginAsync(client, value.Value);
                    //  **net10.0 版の Razor は、ASCII でない文字を文字参照（`&#x...;`）で書く**ので、戻してから探す。
                    string body = WebUtility.HtmlDecode(await res.Content.ReadAsStringAsync());

                    r.VerifyEqual("状態コード（画面を出し直す）", "200", ((int)res.StatusCode).ToString());
                    r.Verify("サインイン失敗のエラーを出す",
                        body.Contains("サインイン試行に失敗しました") || body.Contains("Invalid Sign-in attempt"),
                        "Login_Error の文言を含む", Html.Describe(body));
                }

                r.Step("(" + n + ") 対照 : 正しい Email とパスワード");

                HttpResponseMessage ok = await LoginAsync(client,
                    new[] { P("Email", TestEnv.TestUserEmail(targetKey)), P("Password", password) });

                r.VerifyEqual("状態コード（サインインして移る）", "302", ((int)ok.StatusCode).ToString());
                r.Verify("例外のエラー画面へは移らない",
                    ok.StatusCode == HttpStatusCode.Redirect
                    && !(ok.Headers.Location?.ToString() ?? "").Contains("/Error/Index"),
                    "/Error/Index でない", ok.Headers.Location?.ToString() ?? "(なし)");

                r.Done();
            }
        }

        /// <summary>名前と値の組を作る</summary>
        /// <param name="name">名前</param>
        /// <param name="value">値</param>
        /// <returns>組</returns>
        private static KeyValuePair<string, string> P(string name, string value)
        {
            return new KeyValuePair<string, string>(name, value);
        }

        /// <summary>サインインの画面を開いて、偽造防止のトークンと値を送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="values">送る値</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> LoginAsync(IdPClient client, KeyValuePair<string, string>[] values)
        {
            HttpResponseMessage get = await client.GetAsync("/Account/Login");
            string html = await get.Content.ReadAsStringAsync();

            List<KeyValuePair<string, string>> form = new List<KeyValuePair<string, string>>();

            foreach (KeyValuePair<string, string> hidden in Html.HiddenInputs(html))
            {
                if (hidden.Key == "__RequestVerificationToken")
                {
                    form.Add(hidden);
                }
            }

            form.AddRange(values);
            form.Add(P("RememberMe", "false"));
            form.Add(P("submitButtonName", "normal_signin"));

            return await client.SendRawAsync(HttpMethod.Post, "/Account/Login", new FormUrlEncodedContent(form), null);
        }
    }
}
