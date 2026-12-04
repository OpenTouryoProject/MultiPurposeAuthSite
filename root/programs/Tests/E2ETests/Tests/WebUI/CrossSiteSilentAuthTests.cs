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
//* クラス名        ：CrossSiteSilentAuthTests
//* クラス日本語名  ：RT-457.3 別のサイトの iframe の中の prompt=none（観測）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/03  玄人 幸道         新規（#457）
//*  2026/12/03  玄人 幸道         起動していない対象は、対象を使う前に Skip するようにした（Linux で net48 版を Skip せずに落ちた。#457）
//*  2026/12/04  玄人 幸道         手順 (1) の RP の受け口への移動が確定するまで待ってから、手順 (2) へ移るようにした（#466）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

using Microsoft.Playwright;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.WebUI</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-457.3 RP のページの iframe の中で `prompt=none`（サイレント認証）を送ったとき、サインイン済みの利用者に何を返すか（観測）。
    /// </summary>
    /// <remarks>
    /// **認証 Cookie は `SameSite=Lax`**（net10.0。net48 は属性が無く、Chrome は `Lax` として扱う）なので、
    /// **別のサイトの RP の iframe の中の要求には付かず、サインイン済みでも `login_required` を返す**と見ている。
    /// **ブラウザのサードパーティ Cookie の方針で決まる振る舞いで、不具合ではない**（`check_session_iframe` も広告していない）。
    /// **振る舞いを観測として残し、判定は付けない**（ブラウザの方針しだいで変わる。#457 で決めた）。対照として、同じサイトの iframe も回す。
    ///
    /// 応答は `response_mode=form_post` で受け、RP への POST を経路で止めて拾う（リダイレクトの先の要求は、経路を通らないことがある）。
    /// </remarks>
    public class CrossSiteSilentAuthTests : TargetTestBase
    {
        /// <summary>別のサイトのオリジン（Playwright の経路で返す。名前解決はしない）</summary>
        private const string CrossOrigin = "https://cross-site.example.test";

        /// <summary>待つ上限（秒）</summary>
        private const int WaitSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CrossSiteSilentAuthTests(ITestOutputHelper output) : base(output) { }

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

        /// <summary>RT-457.3 RP のページの iframe の中の prompt=none（観測）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="crossSite">RP のページを別のサイトに置くか</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT457_3_RPのiframeの中のprompt_noneを観測する(string targetKey, bool crossSite)
        {
            TargetInfo target = this.ReachableTarget(targetKey);
            string targetOrigin = new Uri(target.BaseUrl).GetLeftPart(UriPartial.Authority);

            using (IdPClient client = this.Client(targetKey))
            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                TestReport r = this.Report("RT-457.3",
                    "RP のページの iframe の中で `prompt=none` を送ったとき、サインイン済みの利用者に何を返すか（"
                    + (crossSite ? "別のサイト" : "同じサイト（対照）") + "。観測）",
                    "**別のサイトの iframe の中の要求には、`Lax` の認証 Cookie が付かない。**"
                    + "**サイレント認証（RP が iframe で `prompt=none` を送る）が、どう振る舞うかを残す**（ブラウザの方針で決まるので、判定は付けない）",
                    "OIDC Core 1.0 §3.1.2.6 / #457");

                r.Observe("使っているブラウザ", session.Channel);

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_4);

                r.Target("client_name=" + KnownClients.TestClient_4);

                Dictionary<string, string> posted = null;
                string iframeCookie = null;

                await context.RouteAsync(targetOrigin + "/**", async route =>
                {
                    IRequest req = route.Request;

                    //  **RP の受け口（form_post）には進ませない**（自己テストの RP が `code` を引き換えるのを避ける）。
                    if (req.Method == "POST" && req.Url.StartsWith(reg.RedirectUri, StringComparison.OrdinalIgnoreCase))
                    {
                        Dictionary<string, string> p = new Dictionary<string, string>();
                        IdPClient.ParseInto(req.PostData ?? "", p);
                        posted = p;

                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 200, ContentType = "text/html; charset=utf-8", Body = "<html><body>rp</body></html>" });
                        return;
                    }

                    //  **iframe の中の認可要求に付いた Cookie を控える。**
                    if (req.Url.Contains("prompt=none") && req.Frame != null && req.Frame.ParentFrame != null)
                    {
                        Dictionary<string, string> headers = await req.AllHeadersAsync();
                        iframeCookie = headers.ContainsKey("cookie") ? headers["cookie"] : "";
                    }

                    await route.ContinueAsync();
                });

                IPage page = await context.NewPageAsync();

                r.Step("(1) ブラウザでサインインし、トップレベルで一度認可する（同意を記録する。同意の画面が出れば許可する）");

                await WebUi.SignInAsync(page, target, TestEnv.TestUserName(targetKey), target.Config.Get("TestUserPWD"));

                await page.GotoAsync(target.Url("/authorize?" + CrossSiteSilentAuthTests.Query(reg, "rt4573-top", false)),
                    new PageGotoOptions() { WaitUntil = WaitUntilState.Commit });

                DateTime deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                while (posted == null && DateTime.UtcNow < deadline)
                {
                    try
                    {
                        if (0 < await page.Locator("input[name='submit.Grant']").CountAsync())
                        {
                            await page.ClickAsync("input[name='submit.Grant']");
                        }
                    }
                    catch (PlaywrightException)
                    {
                        //  画面の移動の最中（読み直す）。
                    }

                    await Task.Delay(200);
                }

                Assert.True(posted != null && posted.ContainsKey("code"), "前提: トップレベルの認可で、認可コードが RP へ返ること");

                //  **RP の受け口への移動が確定するまで待ってから、手順 (2) へ移る**（#466）。
                //  `posted` は、経路が受け口への POST を受けた時点で立ち、ブラウザの移動はまだ確定していない。
                //  **以前はすぐに次の移動を始めていた**ので、CI の負荷で受け口への移動が後から確定すると、
                //  次の移動が「別の移動に割り込まれた」として例外になった。
                deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                while (!page.Url.StartsWith(reg.RedirectUri, StringComparison.OrdinalIgnoreCase) && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(100);
                }

                Assert.True(page.Url.StartsWith(reg.RedirectUri, StringComparison.OrdinalIgnoreCase),
                    "前提: トップレベルのページが RP の受け口へ移ること（" + page.Url + "）");

                await page.WaitForLoadStateAsync(LoadState.Load);

                r.Step("(2) RP のページ（" + (crossSite ? "別のサイト" : "同じサイト") + "）の iframe の中で、`prompt=none` の認可要求を送る");

                posted = null;

                string rpPage = (crossSite ? CrossOrigin : targetOrigin) + "/__rt457_silent";
                string src = target.Url("/authorize?" + CrossSiteSilentAuthTests.Query(reg, "rt4573-silent", true));

                await context.RouteAsync(rpPage, async route =>
                {
                    await route.FulfillAsync(new RouteFulfillOptions()
                    {
                        Status = 200,
                        ContentType = "text/html; charset=utf-8",
                        Body = "<!DOCTYPE html><html><body><iframe src=\"" + WebUtility.HtmlEncode(src) + "\"></iframe></body></html>"
                    });
                });

                await page.GotoAsync(rpPage, new PageGotoOptions() { WaitUntil = WaitUntilState.Commit });

                deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                while (posted == null && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(200);
                }

                r.Verify("前提：iframe の中から、RP へ応答が返った", posted != null,
                    "返った", posted != null ? "返った" : "**返らない**（" + page.Url + "）");

                Assert.True(posted != null, "前提: iframe の中から RP へ応答が返ること");

                r.Observe("iframe の中の認可要求に付いた Cookie の名前",
                    iframeCookie == null ? "（要求を控えられない）"
                    : string.Join(", ", iframeCookie.Split(';').Select(x => x.Split('=')[0].Trim()).Where(x => x != "")));

                r.Observe("RP へ返った応答",
                    posted.ContainsKey("code") ? "code（サインイン済みとして応答した）"
                    : "error=" + (posted.ContainsKey("error") ? posted["error"] : "（無い）"));

                r.Observe("応答の state", posted.ContainsKey("state") ? posted["state"] : "（無い）");

                r.Done();
            }
        }

        #region Helper

        /// <summary>認可要求のクエリ（form_post で受ける）</summary>
        private static string Query(ClientRegistration reg, string state, bool promptNone)
        {
            Dictionary<string, string> q = new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "response_mode", "form_post" },
                { "client_id", reg.ClientId },
                { "scope", "openid email" },
                { "state", state },
                { "nonce", state + "-nonce" },
                { "redirect_uri", reg.RedirectUri }
            };

            if (promptNone)
            {
                q["prompt"] = "none";
            }

            return IdPClient.BuildQuery(q);
        }

        #endregion
    }
}
