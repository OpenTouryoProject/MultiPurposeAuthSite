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
//* クラス名        ：CrossSiteFederationReturnTests
//* クラス日本語名  ：RT-449 上流が別のサイトでも、ID 連携の戻りでサインインできる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/30  玄人 幸道         新規（#449）
//*  2026/11/30  玄人 幸道         別のサイトからの戻りが起きたことを確かめるようにし、観点を直した（別モデルのレビュー。#449）
//*  2026/12/03  玄人 幸道         戻りの応答を受けるまで待ってから確かめるようにした（固定の 2 秒の待ちをやめた。#454）
//*  2026/12/03  玄人 幸道         差し替えるのを戻り口へ送る自動送信のページだけにし、302 ではなく開き直す形にした（Linux の CI で落ちた。#457）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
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
    /// RT-449 ID 連携の上流が別のサイトにあっても、戻り（OIDC の form_post・SAML2 の POST）でサインインできる。
    /// </summary>
    /// <remarks>
    /// **E2E の上流（`container/E2E`）は `localhost` の別のポートで、同じサイトである。**
    /// **上流が返す自動送信のページだけを、別のサイトのページ（`CrossOrigin`）から返す**ことで、
    /// 戻りの POST を別のサイトから始まった遷移にする（ブラウザは `SameSite` の決まりで Cookie を選ぶ）。
    /// 対照として、差し替えない（同じサイトの）連携も回す。
    /// </remarks>
    public class CrossSiteFederationReturnTests : TargetTestBase
    {
        /// <summary>別のサイトのオリジン（Playwright の経路で返す。名前解決はしない）</summary>
        private const string CrossOrigin = "https://cross-site.example.test";

        /// <summary>待つ上限（秒）</summary>
        private const int WaitSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CrossSiteFederationReturnTests(ITestOutputHelper output) : base(output) { }

        /// <summary>対象 × プロトコル × 同じサイト / 別のサイト</summary>
        public static IEnumerable<object[]> Cases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                foreach (string protocol in new string[] { "oidc", "saml2" })
                {
                    foreach (bool crossSite in new bool[] { false, true })
                    {
                        yield return new object[] { t[0], protocol, crossSite };
                    }
                }
            }
        }

        /// <summary>RT-449.1 上流が別のサイトでも、ID 連携の戻りでサインインできる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">oidc / saml2</param>
        /// <param name="crossSite">戻りを別のサイトから送るか</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT449_1_上流が別のサイトでもID連携の戻りでサインインできる(
            string targetKey, string protocol, bool crossSite)
        {
            string origin;

            using (IdPClient probe = this.Client(targetKey))
            {
                origin = await IdFederation.SkipIfUpstreamIsDownAsync(probe);
            }

            TargetInfo target = TestEnv.Target(targetKey);
            string targetOrigin = new Uri(target.BaseUrl).GetLeftPart(UriPartial.Authority);

            TestReport r = this.Report("RT-449.1",
                "ID 連携の上流が別のサイトにあっても、戻りでサインインできる（" + protocol + "・"
                + (crossSite ? "別のサイト" : "同じサイト（対照）") + "）",
                "**上流からの戻りは、上流のサイトから始まる POST** である。**途中の状態を、その POST でも送られる Cookie（`SameSite=None; Secure`）に置いているか**"
                + "（以前はセッションに置き、セッションの Cookie（net10.0 は `Strict`、net48 は `Lax`）が送られずに失敗した）",
                "#449");

            string endpointPath = protocol == "oidc"
                ? "/Account/IDFederationRedirectEndPoint"
                : Saml2Federation.AcsActionPath;

            string relayed = null;
            string returnCookie = null;
            bool returned = false;

            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                r.Observe("使っているブラウザ", session.Channel);

                //  **上流の自動送信のページを、別のサイトのページに差し替える。**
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
                        if (CrossSiteFederationReturnTests.IsReturnForm(body, targetOrigin + endpointPath))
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

                await context.RouteAsync(CrossOrigin + "/**", async route =>
                {
                    if (route.Request.Url.StartsWith(CrossOrigin + "/relay") && relayed != null)
                    {
                        await route.FulfillAsync(new RouteFulfillOptions()
                        {
                            Status = 200,
                            ContentType = "text/html; charset=utf-8",
                            Body = relayed
                        });
                    }
                    else
                    {
                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 404, Body = "" });
                    }
                });

                //  **戻りの要求に付いた Cookie を控える。**
                await context.RouteAsync(targetOrigin + "/**", async route =>
                {
                    if (new Uri(route.Request.Url).AbsolutePath.Equals(endpointPath, StringComparison.OrdinalIgnoreCase))
                    {
                        returned = true;
                        Dictionary<string, string> headers = await route.Request.AllHeadersAsync();
                        returnCookie = headers.ContainsKey("cookie") ? headers["cookie"] : "";                    }

                    await route.ContinueAsync();
                });

                IPage page = await context.NewPageAsync();

                r.Step("(1) 下流のサインインの画面から、ID 連携（" + protocol + "）を始める");

                await WebUi.GotoAsync(page, target.Url("/Account/Login"));
                await page.FillAsync("#Email", TestEnv.TestUserName(targetKey));
                await page.ClickAsync(protocol == "oidc" ? "#id_federation_signin" : "#id_federation_saml2_signin");

                await WaitUntilAsync(() => page.Url.StartsWith(origin));

                IReadOnlyList<BrowserContextCookiesResult> cookies = await context.CookiesAsync(new[] { target.BaseUrl });

                r.Observe("下流の Cookie（名前・SameSite）",
                    string.Join(" / ", cookies.Select(c => c.Name + "=" + c.SameSite)));

                r.Step("(2) 上流でサインインする（同意の画面が出れば許可する）");

                await page.Locator("#Email").WaitForAsync();
                await page.FillAsync("#Email", TestEnv.UpstreamUserName);
                await page.FillAsync("#Password", target.Config.Get("TestUserPWD"));
                await page.ClickAsync("#normal_signin");

                //  **同意の画面が出れば許可し、差し替えたら別のサイトのページを開き直す。**
                //  **自動送信が別のサイトのページで動かなければ、手で送る**（それでも始まりは別のサイト）。
                bool relayOpened = false;
                DateTime lastRelaySubmit = DateTime.MinValue;
                DateTime deadline = DateTime.UtcNow.AddSeconds(WaitSeconds * 2);

                while (!returned && DateTime.UtcNow < deadline)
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
                        else if (page.Url.StartsWith(CrossOrigin + "/relay") && 2 < (DateTime.UtcNow - lastRelaySubmit).TotalSeconds)
                        {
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
                    //  **差し替えが起きたことを確かめる**（起きなければ、同じサイトの連携を測っただけになる）。
                    r.Verify("前提：戻りを別のサイトのページから送った", relayed != null && returned,
                        "送った", relayed == null ? "**差し替えが起きなかった**（測れていない）"
                            : (returned ? "送った" : "**戻りの要求が無い**（" + page.Url + "）"));

                    Assert.True(relayed != null && returned, "前提: 戻りを別のサイトのページから送ること");
                }
                r.Observe("戻りの要求に付いた Cookie の名前",
                    returnCookie == null ? "（戻りが無い）"
                    : string.Join(", ", returnCookie.Split(';').Select(c => c.Split('=')[0].Trim())));

                //  **戻りの応答を受けるまで待つ**（#454）。`returned` は要求を送り始めた時点で立つ。
                //  **ページが下流のオリジンに移れば、戻りの応答（サインインの Set-Cookie）を受けている。**
                //  **以前は固定の 2 秒だけ待って次へ移っていた**ので、通しの負荷で戻りの処理が 2 秒を超えると、
                //  処理中の戻りの要求を次の移動が打ち切り、サインインが済まなかった。
                await WaitUntilAsync(() => page.Url.StartsWith(targetOrigin, StringComparison.OrdinalIgnoreCase));

                bool responded = page.Url.StartsWith(targetOrigin, StringComparison.OrdinalIgnoreCase);

                r.Verify("前提：戻りの応答を受けた（下流のオリジンへ移った）", responded,
                    "受けた", responded ? "受けた" : "**" + WaitSeconds + " 秒待っても受けない**（" + page.Url + "）");

                r.Observe("戻りの後の画面", page.Url);

                r.Step("(3) 下流でサインインしているか");

                await WebUi.GotoAsync(page, target.Url("/Manage/Index"));

                bool signedIn = !page.Url.Contains("/Account/Login");

                r.Verify("下流でサインインしている", signedIn,
                    "している", signedIn ? "している" : "**していない**（" + page.Url + "）");

                r.Done();
            }
        }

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
    }
}
