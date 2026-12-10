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
//* クラス名        ：UnreadableInputFormTests
//* クラス日本語名  ：RT-488 読めない入力で、画面の送信と SAML の口が落ちない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規（#488）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-488. **読めない入力で、画面の送信（サインイン・同意・デバイスの承認）と SAML の口が落ちない**（#488）。
    /// </summary>
    /// <remarks>
    /// **口 × 値の種類の表は `ANALYSIS-IdP.testcase.md` 2.4 節。**
    /// 画面は、断るときも画面かリダイレクトを返すので、**500 と、例外のエラー画面（`/Error/Index`）へのリダイレクトだけを落とす**
    /// （`UnreadableInput.SendScreenAsync`）。**受けてよいかは見ない。**
    /// </remarks>
    public class UnreadableInputFormTests : TargetTestBase
    {
        /// <summary>NUL 文字</summary>
        private const string Nul = "a\u0000b";

        /// <summary>とても長い値の文字数（#488 の決め。本文に 1 回）</summary>
        private const int VeryLong = 70000;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UnreadableInputFormTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-488.16 サインイン

        /// <summary>RT-488.16 サインインの画面は、読めない送信で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48816_サインインの画面は読めない送信で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.16",
                    "サインインの画面 : 絶対 URI・`//host`・`javascript:`・NUL の ReturnUrl（GET と POST）、70000 文字・NUL のパスワード、Email の 2 回で（Email の無い送信は #525 で外した）、500 にも例外のエラー画面にもならない",
                    "**読めない送信は、サインインの画面を出し直すか、検証のエラーにする。**"
                    + "**`ReturnUrl` で戻り先のクライアントを引く**（#427）ので、外の URL も送る。**誤ったパスワードで送る**（サインインの成否は見ない）。受けてよいかは見ない。",
                    "#488 / #427 / #331");

                UnreadableInput u = new UnreadableInput(r, client.Target);
                string email = TestEnv.TestUserEmail(targetKey);

                r.Target("GET・POST /Account/Login（誤ったパスワード）");

                r.Step("(1) 読めない ReturnUrl（GET の画面と、POST）");

                foreach (KeyValuePair<string, string> returnUrl in new Dictionary<string, string>()
                {
                    { "ReturnUrl が絶対 URI", "https://e2e488.example.com/x" },
                    { "ReturnUrl が //host", "//e2e488.example.com/x" },
                    { "ReturnUrl が javascript:", "javascript:alert(1)" },
                    { "ReturnUrl に NUL", "/" + Nul },
                    { "ReturnUrl が 2000 文字", "/" + new string('a', 1999) }
                })
                {
                    string q = "/Account/Login?ReturnUrl=" + Uri.EscapeDataString(returnUrl.Value);
                    await u.SendScreenAsync("GET : " + returnUrl.Key, client.GetAsync(q));
                    await u.SendScreenAsync("POST : " + returnUrl.Key,
                        LoginAsync(client, q, new[] { P("Email", email), P("Password", "e2e-wrong-488") }));
                }

                r.Step("(2) 読めない Email・パスワード");

                foreach (KeyValuePair<string, KeyValuePair<string, string>[]> value in new Dictionary<string, KeyValuePair<string, string>[]>()
                {
                    { "パスワードが 70000 文字", new[] { P("Email", email), P("Password", new string('a', VeryLong)) } },
                    { "パスワードに NUL", new[] { P("Email", email), P("Password", Nul) } },
                    { "Email を 2 回", new[] { P("Email", email), P("Email", "e2e-other@example.com"), P("Password", "e2e-wrong-488") } }

                    //  **Email の無い送信は外す**（両版で 500。net48 版は例外のエラー画面。#525）。
                })
                {
                    await u.SendScreenAsync(value.Key, LoginAsync(client, "/Account/Login", value.Value));
                }

                u.Report("サインインの画面は、読めない送信で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.17 同意

        /// <summary>RT-488.17 同意の送信は、崩れた認可要求のクエリで落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48817_同意の送信は崩れた認可要求のクエリで落ちない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-488.17",
                    "同意の送信 : 同意の画面の送り先（認可要求のクエリ）に、NUL の state、数でない max_age、配列の claims、2 回の response_type・client_id・state を足して送っても、500 にも例外のエラー画面にもならない",
                    "**同意の送信は、認可要求のクエリをもう一度読む**（画面が作る値ではない）。**崩れたクエリは、RP へのエラーかエラーの画面にする。**"
                    + "**毎回、知らない scope を変えて同意の画面を出す**（同意済みだと画面が出ない）。受けてよいかは見ない。",
                    "#488 / OIDC Core 1.0 §3.1.2.4 / OIDC Core 1.0 §3.1.2.6");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                UnreadableInput u = new UnreadableInput(r, client.Target);
                List<string> reached = new List<string>();

                r.Target("client_name=" + KnownClients.MvcSample + "（サインイン済み）/ 同意の画面の POST");

                foreach (KeyValuePair<string, string> extra in new Dictionary<string, string>()
                {
                    { "state を NUL で 2 回目", "&state=" + Uri.EscapeDataString(Nul) },
                    { "max_age が数でない", "&max_age=abc" },
                    { "claims が配列", "&claims=" + Uri.EscapeDataString("[]") },
                    { "response_type を 2 回", "&response_type=token" },
                    { "client_id を 2 回", "&client_id=e2e-other-client" },
                    { "redirect_uri を 2 回", "&redirect_uri=" + Uri.EscapeDataString("https://e2e488.example.com/cb") }
                })
                {
                    string url = "/authorize?response_type=code&client_id=" + Uri.EscapeDataString(reg.ClientId)
                        + "&redirect_uri=" + Uri.EscapeDataString(reg.RedirectUri)
                        + "&scope=" + Uri.EscapeDataString("openid e2e488c" + Guid.NewGuid().ToString("N").Substring(0, 8))
                        + "&state=e2e-state-488&nonce=e2e-nonce-488";

                    AuthZResponse screen = await IdPClient.ToAuthZResponseAsync(await client.GetAsync(url));

                    if (!screen.NeedsConsent)
                    {
                        reached.Add(extra.Key + "=同意の画面が出ない（" + (int)screen.StatusCode + "）");
                        continue;
                    }

                    Dictionary<string, string> form = Html.HiddenInputs(screen.Body);
                    form["submit.Grant"] = "Grant";

                    await u.SendScreenAsync(extra.Key,
                        client.PostFormAsync(IdPClient.ConsentFormUrl(screen) + extra.Value, form));
                    reached.Add(extra.Key + "=送った");
                }

                r.Observe("同意の画面まで届いたか", string.Join(" / ", reached),
                    "同意の画面が出なければ、その値は送れていない");

                u.Report("同意の送信は、崩れた認可要求のクエリで落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.18 デバイスの承認

        /// <summary>RT-488.18 デバイスの承認の画面は、読めない user_code で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48818_デバイスの承認の画面は読めないuser_codeで落ちない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-488.18",
                    "デバイスの承認（/device_verify）: 書式の違う・NUL・空の user_code、`DeviceAuthZData.UserCode` の列の幅（10 文字）ちょうど・11 文字・70000 文字の user_code、user_code の 2 回で、500 にも例外のエラー画面にもならない",
                    "**発行していない・読めない user_code は、画面で断る**（RFC 8628 §3.3）。**列の幅で引く**ので、その境界の長さも送る。受けてよいかは見ない。",
                    "#488 / RFC 8628 §3.3 / RFC 8628 §6.1");

                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("POST /device_verify（サインイン済み。発行していない user_code）");

                foreach (KeyValuePair<string, KeyValuePair<string, string>[]> value in new Dictionary<string, KeyValuePair<string, string>[]>()
                {
                    { "小文字と記号", new[] { P("user_code", "abcd-efgh!") } },
                    { "NUL", new[] { P("user_code", Nul) } },
                    { "空", new[] { P("user_code", "") } },
                    { "10 文字（列の幅ちょうど）", new[] { P("user_code", "ZZZZZZZZZZ") } },
                    { "11 文字（列の幅を 1 つ超える）", new[] { P("user_code", "ZZZZZZZZZZZ") } },
                    { "70000 文字", new[] { P("user_code", new string('Z', VeryLong)) } },
                    { "user_code を 2 回", new[] { P("user_code", "ZZZZ-ZZZZ"), P("user_code", "YYYY-YYYY") } },
                    { "user_code が無い", new KeyValuePair<string, string>[0] }
                })
                {
                    await u.SendScreenAsync(value.Key, PostFromScreenAsync(client, "/device_verify", value.Value, P("allow", "Allow")));
                }

                u.Report("デバイスの承認の画面は、読めない user_code で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.20 SAML

        /// <summary>RT-488.20 SAML の口は、読めない SAMLRequest・RelayState で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48820_SAMLの口は読めないSAMLRequestで落ちない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-488.20",
                    "SAML（/saml2request）: base64 でない・deflate で戻せない・XML でない SAMLRequest、NUL の RelayState・SigAlg、SAMLRequest の 2 回（HTTP-Redirect）、70000 文字の RelayState と base64 でない SAMLRequest（HTTP-POST）で、500 にも例外のエラー画面にもならない",
                    "**読めない要求は、SP へ戻さずにエラーの画面で断る**（SAML Bindings §3.4.4.1・§3.5.4。応答の宛先が読めない）。"
                    + "**XML の中身（署名・要素）は #484 で測る。**受けてよいかは見ない。",
                    "#488 / SAML Bindings §3.4.4.1 / SAML Bindings §3.5.4 / #484");

                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("GET・POST /saml2request（サインイン済み）");

                r.Step("(1) HTTP-Redirect");

                foreach (KeyValuePair<string, string> query in new Dictionary<string, string>()
                {
                    { "SAMLRequest が base64 でない", "SAMLRequest=" + Uri.EscapeDataString("!!!not-base64!!!") },
                    { "SAMLRequest が deflate で戻せない", "SAMLRequest=" + Uri.EscapeDataString(Convert.ToBase64String(Encoding.UTF8.GetBytes("not-deflate"))) },
                    { "SAMLRequest が XML でない", "SAMLRequest=" + Uri.EscapeDataString(Deflate("not-xml")) },
                    { "SAMLRequest の XML が閉じていない", "SAMLRequest=" + Uri.EscapeDataString(Deflate("<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"")) },
                    { "RelayState に NUL", "SAMLRequest=" + Uri.EscapeDataString(Deflate("not-xml")) + "&RelayState=" + Uri.EscapeDataString(Nul) },
                    { "SigAlg に NUL", "SAMLRequest=" + Uri.EscapeDataString(Deflate("not-xml")) + "&SigAlg=" + Uri.EscapeDataString(Nul) + "&Signature=AAAA" },
                    { "SAMLRequest を 2 回", "SAMLRequest=" + Uri.EscapeDataString(Deflate("not-xml")) + "&SAMLRequest=" + Uri.EscapeDataString(Deflate("x")) }
                })
                {
                    await u.SendScreenAsync(query.Key, client.GetAsync("/saml2request?" + query.Value));
                }

                r.Step("(2) HTTP-POST");

                foreach (KeyValuePair<string, KeyValuePair<string, string>[]> form in new Dictionary<string, KeyValuePair<string, string>[]>()
                {
                    { "POST : SAMLRequest が base64 でない", new[] { P("SAMLRequest", "!!!not-base64!!!") } },
                    { "POST : SAMLRequest が XML でない", new[] { P("SAMLRequest", Convert.ToBase64String(Encoding.UTF8.GetBytes("not-xml"))) } },
                    { "POST : RelayState が 70000 文字", new[] { P("SAMLRequest", Convert.ToBase64String(Encoding.UTF8.GetBytes("not-xml"))), P("RelayState", new string('a', VeryLong)) } },
                    { "POST : SAMLRequest を 2 回", new[] { P("SAMLRequest", "AAAA"), P("SAMLRequest", "BBBB") } }
                })
                {
                    await u.SendScreenAsync(form.Key, client.SendRawAsync(HttpMethod.Post, "/saml2request",
                        new FormUrlEncodedContent(form.Value), null));
                }

                u.Report("SAML の口は、読めない SAMLRequest・RelayState で落ちない");
                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>組を作る</summary>
        /// <param name="name">名前</param>
        /// <param name="value">値</param>
        /// <returns>組</returns>
        private static KeyValuePair<string, string> P(string name, string value)
        {
            return new KeyValuePair<string, string>(name, value);
        }

        /// <summary>ログインの画面を開いて、隠しフィールドと値を送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="url">送り先（ReturnUrl を含めてよい）</param>
        /// <param name="values">送る値（同じ名前を 2 回入れてよい）</param>
        /// <returns>応答</returns>
        private static Task<HttpResponseMessage> LoginAsync(IdPClient client, string url, KeyValuePair<string, string>[] values)
        {
            return PostFromScreenAsync(client, url, values,
                P("RememberMe", "false"), P("submitButtonName", "normal_signin"));
        }

        /// <summary>画面を開いて、その隠しフィールド（偽造防止のトークン）と値を、同じ URL へ送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="url">画面と送り先</param>
        /// <param name="values">送る値（同じ名前を 2 回入れてよい）</param>
        /// <param name="fixedValues">いつも送る値</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostFromScreenAsync(
            IdPClient client, string url, KeyValuePair<string, string>[] values, params KeyValuePair<string, string>[] fixedValues)
        {
            HttpResponseMessage get = await client.GetAsync(url);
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
            form.AddRange(fixedValues);

            return await client.SendRawAsync(HttpMethod.Post, url, new FormUrlEncodedContent(form), null);
        }

        /// <summary>HTTP-Redirect Binding の形（deflate して base64）にする</summary>
        /// <param name="text">中身</param>
        /// <returns>base64</returns>
        private static string Deflate(string text)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                using (DeflateStream ds = new DeflateStream(ms, CompressionMode.Compress, true))
                {
                    byte[] b = Encoding.UTF8.GetBytes(text);
                    ds.Write(b, 0, b.Length);
                }

                return Convert.ToBase64String(ms.ToArray());
            }
        }

        #endregion
    }
}
