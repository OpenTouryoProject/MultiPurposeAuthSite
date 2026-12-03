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
//* クラス名        ：CrossSiteHybridIdPTests
//* クラス日本語名  ：RT-457 下流 IdP（Hybrid-IdP）の一巡が、別のサイトを挟んでも通る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/03  玄人 幸道         新規（#457）
//*  2026/12/03  玄人 幸道         差し替えるのを戻り口へ送る自動送信のページだけにし、302 ではなく開き直す形にした（Linux の CI で落ちた。#457）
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
    /// RT-457 下流 IdP（Hybrid-IdP）の一巡（RP・SP → 下流 → 上流 → 下流 → RP・SP）が、別のサイトを挟んでも通る。
    /// </summary>
    /// <remarks>
    /// **HttpClient の E2E は `SameSite` を見ない**ので、この一巡で別のサイトから届く要求に Cookie が付かない問題（#449・#455・#456 の形）は、ブラウザでしか測れない。
    ///
    /// | 段 | 別のサイトにするもの |
    /// |---|---|
    /// | 一巡の始まり | **RP・SP のページ**（`CrossOrigin`）から、下流へ要求を送る（OIDC は `/authorize` への移動、SAML2 は `/saml2request` への POST） |
    /// | 上流からの戻り | **上流の自動送信のページ**を、別のサイトのページから返す（`RT-449.1` と同じ手。E2E の上流は `localhost` の別のポートで、同じサイトである） |
    ///
    /// - **RP・SP の受け口は経路で止める**（測るのは下流が返した応答）。OIDC の `code` は、要求の記録（リダイレクトの先も含む）から拾う
    /// - **対照**として、同じサイトの一巡を両版で 1 件ずつ回す（OIDC の要求・OIDC の上流）。壊れたのが `SameSite` のせいか、一巡そのもののせいかを見分ける
    /// - **net48 の認証 Cookie（属性なし）の、Chrome の Lax+POST の例外は、ここでは効かない**（サインインの後の POST は、同じサイトの同意の画面だけである）
    /// </remarks>
    public class CrossSiteHybridIdPTests : TargetTestBase
    {
        /// <summary>別のサイトのオリジン（Playwright の経路で返す。名前解決はしない）</summary>
        private const string CrossOrigin = "https://cross-site.example.test";

        /// <summary>待つ上限（秒）</summary>
        private const int WaitSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CrossSiteHybridIdPTests(ITestOutputHelper output) : base(output) { }

        /// <summary>対象 × 下流が受ける要求 × 上流との連携（別のサイト）と、対照（同じサイト。対象ごとに 1 件）。#457 で決めた</summary>
        public static IEnumerable<object[]> Cases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                yield return new object[] { t[0], "oidc", "oidc", false };

                foreach (string request in new string[] { "oidc", "saml2" })
                {
                    foreach (string upstream in new string[] { "oidc", "saml2" })
                    {
                        yield return new object[] { t[0], request, upstream, true };
                    }
                }
            }
        }

        /// <summary>RT-457.1 下流 IdP の一巡が、別のサイトを挟んでも通る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="request">下流が受ける要求（oidc / saml2）</param>
        /// <param name="upstream">上流との連携（oidc / saml2）</param>
        /// <param name="crossSite">始まりと戻りを別のサイトから送るか</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT457_1_下流IdPの一巡が別のサイトを挟んでも通る(
            string targetKey, string request, string upstream, bool crossSite)
        {
            string origin;

            using (IdPClient probe = this.Client(targetKey))
            {
                origin = await IdFederation.SkipIfUpstreamIsDownAsync(probe);
            }

            TargetInfo target = TestEnv.Target(targetKey);
            string targetOrigin = new Uri(target.BaseUrl).GetLeftPart(UriPartial.Authority);

            TestReport r = this.Report("RT-457.1",
                "下流 IdP の一巡（" + (request == "oidc" ? "OIDC の RP" : "SAML2 の SP") + " → 下流 → "
                + upstream.ToUpperInvariant() + " の上流 → 下流 → " + (request == "oidc" ? "RP" : "SP") + "）が通る（"
                + (crossSite ? "別のサイト" : "同じサイト（対照）") + "）",
                "**RP・SP と上流が別のサイトにあると、一巡のうち、別のサイトから届く要求（始まりの要求・上流からの戻りの POST）には `Lax`・`Strict` の Cookie が付かない。**"
                + "**それでも、途中の状態（ID 連携の状態・預けた SAML2 の要求）を失わず、RP・SP へ応答を返すか**",
                "OIDC Core 1.0 §3.1.2.5 / SAML Profiles §4.1.3.5 / #457");

            r.Target(target.DisplayName + " ← 上流 " + origin);

            string returnPath = upstream == "oidc" ? "/Account/IDFederationRedirectEndPoint" : Saml2Federation.AcsActionPath;
            string startHtml;
            string redirectUri = null;
            string requestId = null;
            const string State = "rt457-state";

            using (IdPClient c = this.Client(targetKey))
            {
                if (request == "oidc")
                {
                    ClientRegistration reg = Flows.InjectedRegistration(c, KnownClients.TestClient_4);
                    redirectUri = reg.RedirectUri;

                    string url = target.Url("/authorize?" + IdPClient.BuildQuery(new Dictionary<string, string>()
                    {
                        { "response_type", "code" },
                        { "client_id", reg.ClientId },
                        { "scope", "openid email" },
                        { "state", State },
                        { "nonce", "rt457-nonce" },
                        { "redirect_uri", reg.RedirectUri }
                    }));

                    startHtml = "<!DOCTYPE html><html><body><a id=\"go\" href=\"" + WebUtility.HtmlEncode(url) + "\">go</a>"
                        + "<script>document.getElementById('go').click();</script></body></html>";
                }
                else
                {
                    //  **署名した本物の要求が要る**ので、自己テスト（SP を兼ねる）で作る（`RT-456.1` と同じ）。
                    await c.SignInAsync();

                    HttpResponseMessage started = await c.StartSelfTestAsync("Saml2PostPostBinding", "normal");
                    string form = await started.Content.ReadAsStringAsync();
                    Dictionary<string, string> hidden = Html.HiddenInputs(form);

                    Assert.True(hidden != null && hidden.ContainsKey("SAMLRequest"), "前提: 要求の自動送信フォームが返ること");

                    Match idMatch = Regex.Match(Saml2.FromPostValue(hidden["SAMLRequest"]) ?? "", "\\sID=\"(?<id>[^\"]+)\"");

                    Assert.True(idMatch.Success, "前提: 要求の ID を読めること");

                    requestId = idMatch.Groups["id"].Value;
                    startHtml = CrossSiteHybridIdPTests.AutoPost(c.ToLocalUrl(Html.FormAttribute(form, "action")), hidden);
                }
            }

            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                r.Observe("使っているブラウザ", session.Channel);

                string relayed = null;
                string returnCookie = null;
                bool returned = false;
                string codeUrl = null;
                string samlResponse = null;

                //  **上流の自動送信のページを、別のサイトのページに差し替える**（`RT-449.1` と同じ）。
                await context.RouteAsync(origin + "/**", async route =>
                {
                    if (!crossSite)
                    {
                        await route.ContinueAsync();
                        return;
                    }

                    //  **リダイレクトは、ここで追う**（既定）。**ブラウザが追ったリダイレクトの先は、経路を通らない**ので、差し替えられない。
                    IAPIResponse res = await route.FetchAsync();
                    string type = res.Headers.ContainsKey("content-type") ? res.Headers["content-type"] : "";

                    if (res.Status == 200 && type.Contains("text/html"))
                    {
                        string body = await res.TextAsync();

                        //  **下流の戻り口へ送る自動送信のページだけを差し替える**（フォームの action で見る。#457）。
                        //  **以前は下流の URL を含むページを全部差し替えていた**（戻り先の URL を値に持つ同意の画面なども当たりうる）。
                        if (CrossSiteHybridIdPTests.IsReturnForm(body, targetOrigin + returnPath))
                        {
                            relayed = body;

                            //  **302 で別のサイトへ転送せず、テストが別のサイトのページを開き直す**（#457）。
                            //  **Linux の CI の Chromium では、経路で作った 302 の先（別のサイトのページ）へ移らず、**
                            //  **ブラウザが上流の `/authorize` を開き直していた**（上流のログ。ここで追ったリダイレクトの `Set-Cookie` はブラウザに渡らないので、
                            //  **未サインインとして扱われ、戻りが起きなかった**）。**開く先をテストが決める。**
                            await route.FulfillAsync(new RouteFulfillOptions()
                            {
                                Status = 200,
                                ContentType = "text/html; charset=utf-8",
                                Body = "<!DOCTYPE html><html><body>relaying</body></html>"
                            });

                            return;
                        }
                    }

                    await route.FulfillAsync(new RouteFulfillOptions() { Response = res });
                });

                string startUrl = (crossSite ? CrossOrigin : targetOrigin) + "/__rt457_client";

                await context.RouteAsync(CrossOrigin + "/**", async route =>
                {
                    if (route.Request.Url.StartsWith(CrossOrigin + "/relay") && relayed != null)
                    {
                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 200, ContentType = "text/html; charset=utf-8", Body = relayed });
                    }
                    else if (route.Request.Url.StartsWith(startUrl))
                    {
                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 200, ContentType = "text/html; charset=utf-8", Body = startHtml });
                    }
                    else
                    {
                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 404, Body = "" });
                    }
                });

                //  **OIDC の `code` は、要求の記録から拾う**（同意の POST の 302 の先は、経路を通らないことがある）。
                context.Request += (sender, req) =>
                {
                    if (redirectUri != null && codeUrl == null
                        && req.Url.StartsWith(redirectUri, StringComparison.OrdinalIgnoreCase) && req.Url.Contains("code="))
                    {
                        codeUrl = req.Url;
                    }
                };

                await context.RouteAsync(targetOrigin + "/**", async route =>
                {
                    IRequest req = route.Request;
                    Uri u = new Uri(req.Url);

                    if (!crossSite && req.Url.StartsWith(startUrl))
                    {
                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 200, ContentType = "text/html; charset=utf-8", Body = startHtml });
                        return;
                    }

                    if (u.AbsolutePath.Equals(returnPath, StringComparison.OrdinalIgnoreCase))
                    {
                        returned = true;
                        Dictionary<string, string> headers = await req.AllHeadersAsync();
                        returnCookie = headers.ContainsKey("cookie") ? headers["cookie"] : "";
                    }

                    //  **RP の受け口には進ませない**（自己テストの RP が `code` を引き換えるのを避ける）。
                    if (redirectUri != null && req.Url.StartsWith(redirectUri, StringComparison.OrdinalIgnoreCase))
                    {
                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 200, ContentType = "text/html; charset=utf-8", Body = "<html><body>rp</body></html>" });
                        return;
                    }

                    //  **SP の ACS へ送られた応答を控え、ACS には進ませない**（下流の ID 連携の ACS は除く）。
                    if (req.Method == "POST" && (req.PostData ?? "").Contains("SAMLResponse=")
                        && !u.AbsolutePath.Equals(Saml2Federation.AcsActionPath, StringComparison.OrdinalIgnoreCase))
                    {
                        Dictionary<string, string> posted = new Dictionary<string, string>();
                        IdPClient.ParseInto(req.PostData, posted);
                        samlResponse = posted.ContainsKey("SAMLResponse") ? posted["SAMLResponse"] : "";

                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 200, ContentType = "text/html; charset=utf-8", Body = "<html><body>sp</body></html>" });
                        return;
                    }

                    await route.ContinueAsync();
                });

                IPage page = await context.NewPageAsync();

                r.Step("(1) " + (request == "oidc" ? "RP" : "SP") + " のページ（" + (crossSite ? "別のサイト" : "同じサイト")
                    + "）から、下流へ要求を送る。下流のサインインの画面へ送られる");

                await page.GotoAsync(startUrl, new PageGotoOptions() { WaitUntil = WaitUntilState.Commit });
                await WaitUntilAsync(() => page.Url.Contains("/Account/Login"));

                r.Verify("前提：下流のサインインの画面へ送られた", page.Url.Contains("/Account/Login"),
                    "送られた", page.Url.Contains("/Account/Login") ? "送られた" : "**送られない**（" + page.Url + "）");

                Assert.True(page.Url.Contains("/Account/Login"), "前提: 下流のサインインの画面へ送られること");

                r.Step("(2) 下流のサインインの画面から、ID 連携（" + upstream + "）を始め、上流でサインインする");

                await page.Locator("#Email").WaitForAsync();
                await page.FillAsync("#Email", TestEnv.TestUserName(targetKey));
                await page.ClickAsync(upstream == "oidc" ? "#id_federation_signin" : "#id_federation_saml2_signin");

                await WaitUntilAsync(() => page.Url.StartsWith(origin));
                await page.Locator("#Email").WaitForAsync();
                await page.FillAsync("#Email", TestEnv.UpstreamUserName);
                await page.FillAsync("#Password", target.Config.Get("TestUserPWD"));
                await page.ClickAsync("#normal_signin");

                r.Step("(3) 上流から下流へ戻り（" + (crossSite ? "別のサイトのページから" : "同じサイトから")
                    + "）、" + (request == "oidc" ? "RP" : "SP") + " へ応答が返る（同意の画面が出れば許可する）");

                DateTime deadline = DateTime.UtcNow.AddSeconds(WaitSeconds * 2);
                DateTime lastRelaySubmit = DateTime.UtcNow;
                bool relayOpened = false;

                while (codeUrl == null && samlResponse == null && DateTime.UtcNow < deadline)
                {
                    try
                    {
                        if (crossSite && relayed != null && !relayOpened)
                        {
                            //  **差し替えたら、別のサイトのページを開き直す**（そのページの自動送信が、戻りの POST になる）。
                            relayOpened = true;
                            lastRelaySubmit = DateTime.UtcNow;
                            await page.GotoAsync(CrossOrigin + "/relay", new PageGotoOptions() { WaitUntil = WaitUntilState.Commit });
                        }
                        else if (0 < await page.Locator("input[name='submit.Grant']").CountAsync())
                        {
                            await page.ClickAsync("input[name='submit.Grant']");
                        }
                        else if (page.Url.StartsWith(CrossOrigin + "/relay") && !returned
                            && 2 < (DateTime.UtcNow - lastRelaySubmit).TotalSeconds)
                        {
                            //  **自動送信が動かなければ、手で送る**（それでも始まりは別のサイト。`RT-449.1` と同じ）。
                            lastRelaySubmit = DateTime.UtcNow;
                            await page.EvaluateAsync("() => document.forms[0].submit()");
                        }
                    }
                    catch (PlaywrightException)
                    {
                        //  画面の移動の最中（読み直す）。
                    }

                    await Task.Delay(200);
                }

                if (crossSite)
                {
                    //  **差し替えが起きたことを確かめる**（起きなければ、同じサイトの一巡を測っただけになる）。
                    r.Verify("前提：上流からの戻りを、別のサイトのページから送った", relayed != null && returned,
                        "送った", relayed == null ? "**差し替えが起きなかった**（測れていない）"
                            : (returned ? "送った" : "**戻りの要求が無い**（" + page.Url + "）"));

                    Assert.True(relayed != null && returned, "前提: 戻りを別のサイトのページから送ること");
                }

                r.Observe("戻りの要求に付いた下流の Cookie の名前",
                    returnCookie == null ? "（戻りが無い）"
                    : string.Join(", ", returnCookie.Split(';').Select(x => x.Split('=')[0].Trim()).Where(x => !x.StartsWith("upstream") && !x.StartsWith(".upstream"))));

                if (request == "oidc")
                {
                    string query = codeUrl == null ? "" : new Uri(codeUrl).Query.TrimStart('?');
                    Dictionary<string, string> p = new Dictionary<string, string>();
                    IdPClient.ParseInto(query, p);

                    r.Verify("RP の redirect_uri へ code が返る", p.ContainsKey("code") && p["code"] != "",
                        "返る", codeUrl == null ? "**返らない**（" + page.Url + "）" : "返った");

                    r.VerifyEqual("返った state が、要求の state", State, p.ContainsKey("state") ? p["state"] : "（無い）");
                }
                else
                {
                    r.Verify("SP の ACS へ応答を送る", samlResponse != null,
                        "送る", samlResponse != null ? "送った" : "**送らない**（" + page.Url + "）");

                    Saml2Response response = (samlResponse == null) ? null : Saml2.ReadResponse(Saml2.FromPostValue(samlResponse));

                    r.VerifyEqual("応答の InResponseTo が、要求の ID", requestId, response == null ? "（応答なし）" : response.InResponseTo);

                    r.Verify("応答の StatusCode が Success", response != null && (response.StatusCode ?? "").EndsWith(":Success"),
                        "Success", response == null ? "（応答なし）" : (response.StatusCode ?? "（無い）"));
                }

                r.Done();
            }
        }

        #region Helper

        /// <summary>下流の戻り口へ送る自動送信のページか（フォームの action で見る。#457）</summary>
        /// <param name="body">上流の応答の HTML</param>
        /// <param name="returnUrl">下流の戻り口の URL</param>
        /// <returns>そうなら true</returns>
        private static bool IsReturnForm(string body, string returnUrl)
        {
            Match m = Regex.Match(body ?? "", "<form[^>]*\\saction=\"(?<a>[^\"]*)\"", RegexOptions.IgnoreCase);

            return m.Success && WebUtility.HtmlDecode(m.Groups["a"].Value).StartsWith(returnUrl, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>条件が満たされるまで待つ</summary>
        private static async Task WaitUntilAsync(Func<bool> condition)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

            while (!condition() && DateTime.UtcNow < deadline)
            {
                await Task.Delay(200);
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
