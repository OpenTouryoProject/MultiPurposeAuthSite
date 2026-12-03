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
//* クラス名        ：CrossSiteSaml2PostRequestTests
//* クラス日本語名  ：RT-456 SP のサイトから HTTP-POST Binding で届いた要求でも、サインイン済みならパスワードを求めずに応答する
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/03  玄人 幸道         新規（#456）
//*  2026/12/03  玄人 幸道         起動していない対象は、対象を使う前に Skip するようにした（Linux で net48 版を Skip せずに落ちた。#457）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using Microsoft.Playwright;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.WebUI</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-456 SP のサイトから HTTP-POST Binding で届いた `AuthnRequest` でも、サインイン済みならパスワードを求めずに応答する。
    /// </summary>
    /// <remarks>
    /// **SP のサイトからの POST には、認証 Cookie（`SameSite=Lax`）が付かない**ので、サインイン済みでも未サインインに見える。
    /// **以前は要求を預けてサインインの画面へ直に送り、net10.0 版は毎回パスワードを求めた**（SSO が効かなかった）。
    /// **いまは続きの口（GET）へ送る**ので、トップレベルの GET に付く認証 Cookie で、サインイン済みと分かる。
    /// **HttpClient は `SameSite` を見ずに Cookie を送る**ので、ブラウザで、別のサイトのページから送って測る。
    ///
    /// **net48 の認証 Cookie は `SameSite` の属性を持たず、Chrome は作られてから 2 分の間だけ、別のサイトからの POST にも付ける**（Lax+POST の例外）。
    /// 2 分を待たずに測るため、**送る前に、対象の `Lax` の Cookie を、`SameSite=Lax` を明示したものに置き換える**（RT-455 と同じ）。
    /// </remarks>
    public class CrossSiteSaml2PostRequestTests : TargetTestBase
    {
        /// <summary>別のサイトのオリジン（Playwright の経路で返す。名前解決はしない）</summary>
        private const string CrossOrigin = "https://cross-site.example.test";

        /// <summary>待つ上限（秒）</summary>
        private const int WaitSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CrossSiteSaml2PostRequestTests(ITestOutputHelper output) : base(output) { }

        /// <summary>対象 × 同じサイト / 別のサイト</summary>
        public static IEnumerable<object[]> Cases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                foreach (bool crossSite in new bool[] { false, true })
                {
                    yield return new object[] { t[0], crossSite };
                }
            }
        }

        /// <summary>RT-456.1 SP のサイトから POST の要求を送っても、サインイン済みならパスワードを求めずに応答する</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="crossSite">別のサイトのページから送るか</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT456_1_SPのサイトからのPOSTの要求でもサインイン済みならSSOする(string targetKey, bool crossSite)
        {
            TargetInfo target = this.ReachableTarget(targetKey);
            string targetOrigin = new Uri(target.BaseUrl).GetLeftPart(UriPartial.Authority);

            TestReport r = this.Report("RT-456.1",
                "SP のサイトから HTTP-POST Binding で届いた AuthnRequest でも、サインイン済みならパスワードを求めずに応答する（"
                + (crossSite ? "別のサイト" : "同じサイト（対照）") + "）",
                "**SP のサイトからの POST には、認証 Cookie（`SameSite=Lax`）が付かない。**"
                + "**以前は要求を預けてサインインの画面へ直に送り、net10.0 版は毎回パスワードを求めた**（SSO が効かなかった）。"
                + "**続きの口（GET）へ送り、そこに付く認証 Cookie で、サインイン済みなら応答する**",
                "SAML Profiles §4.1.3.4・§4.1.3.5 / #456");

            string action;
            Dictionary<string, string> hidden;

            using (IdPClient sp = await this.SignedInClientAsync(targetKey))
            {
                HttpResponseMessage started = await sp.StartSelfTestAsync("Saml2PostPostBinding", "normal");
                string form = await started.Content.ReadAsStringAsync();
                action = sp.ToLocalUrl(Html.FormAttribute(form, "action"));
                hidden = Html.HiddenInputs(form);
            }

            Assert.True(hidden != null && hidden.ContainsKey("SAMLRequest"), "前提: 要求の自動送信フォームが返ること");

            Match idMatch = Regex.Match(Saml2.FromPostValue(hidden["SAMLRequest"]) ?? "", "\\sID=\"(?<id>[^\"]+)\"");

            Assert.True(idMatch.Success, "前提: 要求の ID を読めること");

            string requestId = idMatch.Groups["id"].Value;
            string requestPath = new Uri(action).AbsolutePath;

            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                r.Observe("使っているブラウザ", session.Channel);

                r.Step("(1) ブラウザでサインインする");

                IPage page = await context.NewPageAsync();

                await WebUi.SignInAsync(page, target, TestEnv.TestUserName(targetKey), target.Config.Get("TestUserPWD"));

                //  **Lax+POST の例外（net48）を外す**（クラスのコメント）。
                await CrossSiteSaml2PostRequestTests.MakeLaxExplicitAsync(context, target);

                IReadOnlyList<BrowserContextCookiesResult> cookies = await context.CookiesAsync(new[] { target.BaseUrl });
                string authCookie = cookies.Select(x => x.Name).FirstOrDefault(CrossSiteSaml2PostRequestTests.IsAuthCookie);

                Assert.True(authCookie != null, "前提: 認証 Cookie があること");

                r.Step("(2) " + (crossSite ? "別のサイト" : "同じサイト") + "のページの自動送信フォームで、自己テストで作った署名した AuthnRequest を IdP へ POST する");

                string firstCookie = null;
                string samlResponse = null;

                await context.RouteAsync(targetOrigin + "/**", async route =>
                {
                    IRequest req = route.Request;

                    if (req.Method == "POST" && new Uri(req.Url).AbsolutePath.Equals(requestPath, StringComparison.OrdinalIgnoreCase) && firstCookie == null)
                    {
                        Dictionary<string, string> headers = await req.AllHeadersAsync();
                        firstCookie = headers.ContainsKey("cookie") ? headers["cookie"] : "";
                    }

                    if (req.Method == "POST" && (req.PostData ?? "").Contains("SAMLResponse="))
                    {
                        //  **ACS へ送られた応答を控え、ACS には進ませない**（測るのは IdP の応答）。
                        Dictionary<string, string> posted = new Dictionary<string, string>();
                        IdPClient.ParseInto(req.PostData, posted);
                        samlResponse = posted.ContainsKey("SAMLResponse") ? posted["SAMLResponse"] : "";

                        await route.FulfillAsync(new RouteFulfillOptions()
                        { Status = 200, ContentType = "text/html; charset=utf-8", Body = "<html><body>acs</body></html>" });

                        return;
                    }

                    await route.ContinueAsync();
                });

                string probeUrl = (crossSite ? CrossOrigin : targetOrigin) + "/__rt456_sp";

                await context.RouteAsync(probeUrl, async route =>
                {
                    await route.FulfillAsync(new RouteFulfillOptions()
                    {
                        Status = 200,
                        ContentType = "text/html; charset=utf-8",
                        Body = CrossSiteSaml2PostRequestTests.AutoPost(action, hidden)
                    });
                });

                await page.GotoAsync(probeUrl, new PageGotoOptions() { WaitUntil = WaitUntilState.Commit });

                DateTime deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                while (samlResponse == null && !page.Url.Contains("/Account/Login") && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(200);
                }

                if (crossSite)
                {
                    //  **別のサイトからの POST に、認証 Cookie が付かないこと**（付けば、直す前の形を測れていない）。
                    bool without = firstCookie != null && !CrossSiteSaml2PostRequestTests.HasCookie(firstCookie, authCookie);

                    r.Verify("前提：別のサイトからの POST に、認証 Cookie が付かない", without,
                        "付かない", firstCookie == null ? "**POST が無い**" : (without ? "付かない" : "**付いた**（測れていない）"));

                    Assert.True(without, "前提: 別のサイトからの POST に認証 Cookie が付かないこと");
                }

                bool password = !page.Url.Contains("/Account/Login") ? false : 0 < await page.Locator("#Password").CountAsync();

                r.Verify("パスワードを求めない（サインインの画面に送られない）", !password && !page.Url.Contains("/Account/Login"),
                    "求めない", page.Url.Contains("/Account/Login") ? "**サインインの画面**（" + page.Url + "）" : "求めない");

                r.Verify("SP の ACS へ応答を送る", samlResponse != null,
                    "送る", samlResponse != null ? "送った" : "**送らない**（" + page.Url + "）");

                Saml2Response response = (samlResponse == null) ? null : Saml2.ReadResponse(Saml2.FromPostValue(samlResponse));

                r.VerifyEqual("応答の InResponseTo が、要求の ID", requestId, response == null ? "（応答なし）" : response.InResponseTo);

                r.Verify("応答の StatusCode が Success", response != null && (response.StatusCode ?? "").EndsWith(":Success"),
                    "Success", response == null ? "（応答なし）" : (response.StatusCode ?? "（無い）"));

                r.Done();
            }
        }

        #region 部品

        /// <summary>認証 Cookie の名前か（net10.0 は Identity.Application、net48 は ApplicationCookie。接頭辞が付くことがある）</summary>
        private static bool IsAuthCookie(string name)
        {
            return name.Contains("Identity.Application") || name.Contains("ApplicationCookie");
        }

        /// <summary>Cookie ヘッダに、その名前の Cookie があるか</summary>
        private static bool HasCookie(string header, string name)
        {
            return (header ?? "").Split(';').Any(x => x.Split('=')[0].Trim() == name);
        }

        /// <summary>対象の `Lax` の Cookie を、`SameSite=Lax` を明示したものに置き換える（Chrome の Lax+POST の例外を外す）</summary>
        private static async Task MakeLaxExplicitAsync(IBrowserContext context, TargetInfo target)
        {
            IReadOnlyList<BrowserContextCookiesResult> cookies = await context.CookiesAsync(new[] { target.BaseUrl });

            List<Microsoft.Playwright.Cookie> replaced = cookies.Where(x => x.SameSite == SameSiteAttribute.Lax).Select(x => new Microsoft.Playwright.Cookie()
            {
                Name = x.Name,
                Value = x.Value,
                Domain = x.Domain,
                Path = x.Path,
                Expires = x.Expires,
                HttpOnly = x.HttpOnly,
                Secure = x.Secure,
                SameSite = SameSiteAttribute.Lax
            }).ToList();

            if (0 < replaced.Count)
            {
                await context.AddCookiesAsync(replaced);
            }
        }

        /// <summary>自動送信のフォーム（SP のページの代わり）</summary>
        private static string AutoPost(string action, IDictionary<string, string> fields)
        {
            StringBuilder sb = new StringBuilder();

            sb.Append("<!DOCTYPE html><html><body onload=\"document.forms[0].submit()\"><form method=\"post\" action=\"")
              .Append(WebUtility.HtmlEncode(action)).Append("\">");

            foreach (KeyValuePair<string, string> kv in fields)
            {
                sb.Append("<input type=\"hidden\" name=\"").Append(WebUtility.HtmlEncode(kv.Key))
                  .Append("\" value=\"").Append(WebUtility.HtmlEncode(kv.Value)).Append("\"/>");
            }

            sb.Append("</form></body></html>");

            return sb.ToString();
        }

        #endregion
    }
}
