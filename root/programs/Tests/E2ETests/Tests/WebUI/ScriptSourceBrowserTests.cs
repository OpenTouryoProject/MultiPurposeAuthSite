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
//* クラス名        ：ScriptSourceBrowserTests
//* クラス日本語名  ：RT-576.2 CSP の script-src 'self' の下で、画面が動く（ブラウザ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#576）
//*  2026/12/29  玄人 幸道         RT-576.2 で、RP の受け口への移動が確定するまで待ってから次の画面へ移るようにした（#466 と同じ型。#622）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

using Microsoft.Playwright;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.WebUI</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-576.2 CSP の `script-src 'self'` の下で、画面のスクリプトが動き、CSP の違反が出ない（#576）。
    /// </summary>
    /// <remarks>
    /// **`script-src 'self'` は、インラインのスクリプト・`on*` 属性・`javascript:` の URL・文字列の実行を動かさない。**
    /// **画面に残っていれば、ブラウザでは黙って動かなくなる**（HttpClient の E2E は画面のスクリプトを動かさないので、気付けない）。
    /// **ブラウザで主な流れを通し、外に出したスクリプトが動いたこと（画面の結果）と、CSP の違反がコンソールに出ないことを測る。**
    ///
    /// | 手順 | 動いたことの印 | 外に出したもの |
    /// |---|---|---|
    /// | サインインの画面でボタンを押す | サインインの画面から移る | `login.js`（`#normal_signin` のハンドラ） |
    /// | 共通の初期化 | `Fx_AjaxProgressDialog` ができる・`baseUrl` が在る | `layout.js`（body の onload・baseUrl）、`common.js`（関数を渡す `setTimeout`） |
    /// | メニューを押す | メニューのトップへ移る | `layout.js`（`data-mpas-href`） |
    /// | form_post の応答 | RP の `redirect_uri` へ POST が届く | `autosubmit.js` |
    /// | 自己テストの Implicit の画面 | `#debug` にフラグメントが出る | `implicitclient.js` |
    ///
    /// **2FA のプッシュの待ち受け・WebAuthn・認証アプリの QR コードの画面は、ここでは通さない**（端末・認証器・2FA の有効化が要る。
    /// 外に出したことの後戻りは、単体テスト `ViewScriptPolicyTests` が画面のソースで見る）。
    /// </remarks>
    public class ScriptSourceBrowserTests : TargetTestBase
    {
        /// <summary>画面が移る・RP へ届くのを待つ上限（秒）</summary>
        private const int WaitSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ScriptSourceBrowserTests(ITestOutputHelper output) : base(output) { }

        #region RT-576.2

        /// <summary>RT-576.2 CSP の script-src 'self' の下で、主な画面のスクリプトが動き、CSP の違反が出ない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT57602_CSPの下で画面のスクリプトが動く(string targetKey)
        {
            TargetInfo target = this.ReachableTarget(targetKey);
            string targetOrigin = new Uri(target.BaseUrl).GetLeftPart(UriPartial.Authority);

            using (IdPClient client = this.Client(targetKey))
            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                TestReport r = this.Report("RT-576.2",
                    "CSP の `script-src 'self'` の下で、サインイン・共通の初期化・メニュー・form_post の応答・自己テストの Implicit の画面のスクリプトが動き、CSP の違反が出ない",
                    "**インラインのスクリプトと `on*` 属性は、`script-src 'self'` では動かない**。"
                    + "**外のファイルに出したスクリプトが動いたこと**（画面の結果）と、**ブラウザが CSP の違反を出さないこと**を見る。",
                    "OWASP ASVS 5.0.0 3.4.3 / CSP Level 3 §6.1.10 / #576");

                r.Observe("使っているブラウザ", session.Channel);

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_4);

                r.Target("ブラウザ（" + target.BaseUrl + "）・client_name=" + KnownClients.TestClient_4);

                //  **CSP の違反は、ブラウザがコンソールに出す**（ページを移っても拾える）。
                List<string> violations = new List<string>();

                context.Console += (_, msg) =>
                {
                    if (msg.Text.IndexOf("Content Security Policy", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        lock (violations) { violations.Add(msg.Text); }
                    }
                };

                Dictionary<string, string> posted = null;

                await context.RouteAsync(targetOrigin + "/**", async route =>
                {
                    IRequest req = route.Request;

                    //  **RP の受け口（form_post）には進ませない**（`RT-457.3` と同じ。自己テストの RP が `code` を引き換えるのを避ける）。
                    if (req.Method == "POST" && req.Url.StartsWith(reg.RedirectUri, StringComparison.OrdinalIgnoreCase))
                    {
                        Dictionary<string, string> p = new Dictionary<string, string>();
                        IdPClient.ParseInto(req.PostData ?? "", p);
                        posted = p;

                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 200, ContentType = "text/html; charset=utf-8", Body = "<html><body>rp</body></html>" });
                        return;
                    }

                    await route.ContinueAsync();
                });

                IPage page = await context.NewPageAsync();

                r.Step("(1) サインインの画面を開く（CSP が付いていることを確かめる）");

                IResponse loginRes = await page.GotoAsync(target.Url("/Account/Login"),
                    new PageGotoOptions() { WaitUntil = WaitUntilState.DOMContentLoaded });

                string csp = loginRes == null ? null : await loginRes.HeaderValueAsync("content-security-policy");
                bool hasScriptSrc = (csp ?? "").Split(';').Any(d => d.Trim().StartsWith("script-src 'self'", StringComparison.OrdinalIgnoreCase));

                r.Verify("前提：画面の CSP に script-src 'self' が付く", hasScriptSrc,
                    "付く", "Content-Security-Policy=" + (csp ?? "（無し）"));

                Assert.True(hasScriptSrc, "前提: CSP に script-src 'self' が付くこと（付いていなければ、測れていない）");

                r.Step("(2) 入力してサインインのボタンを押す（login.js）");

                await page.FillAsync("#Email", TestEnv.TestUserName(targetKey));
                await page.FillAsync("#Password", target.Config.Get("TestUserPWD"));
                await page.ClickAsync("#normal_signin");

                DateTime deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                while (page.Url.Contains("/Account/Login") && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(100);
                }

                bool signedIn = !page.Url.Contains("/Account/Login");

                r.Verify("サインインの画面から移る", signedIn,
                    "移る", signedIn ? "移った" : "**移らない**（" + page.Url + "）");

                Assert.True(signedIn, "前提: サインインできること");

                r.Step("(3) 共通の初期化（layout.js の load のハンドラと、Open棟梁 の common.js の setTimeout）が動く");

                bool initialized = false;
                deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                while (!initialized && DateTime.UtcNow < deadline)
                {
                    try
                    {
                        initialized = await page.EvaluateAsync<bool>(
                            "() => !!(window.Fx_AjaxProgressDialog && window.Fx_AjaxProgressDialog.id === 'AjaxProgressDialog')");
                    }
                    catch (PlaywrightException)
                    {
                        //  画面の移動の最中（読み直す）。
                    }

                    if (!initialized) { await Task.Delay(200); }
                }

                r.Verify("Open棟梁 の初期化が動いた（Fx_AjaxProgressDialog ができる）", initialized,
                    "動いた", initialized ? "動いた" : "**動かない**");

                string baseUrl = await page.EvaluateAsync<string>("() => typeof baseUrl === 'string' ? baseUrl : null");
                string expectedBase = new Uri(target.BaseUrl).AbsolutePath.TrimEnd('/') + "/";

                r.VerifyEqual("baseUrl（layout.js が data-base-url で受ける）", expectedBase, baseUrl ?? "（無し）");

                r.Step("(4) メニュー（data-mpas-href）を押す");

                await page.GotoAsync(target.Url("/Manage/Index"), new PageGotoOptions() { WaitUntil = WaitUntilState.DOMContentLoaded });
                await page.ClickAsync("#menu-content li[data-mpas-href]");

                deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                while (page.Url.Contains("/Manage") && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(100);
                }

                bool moved = !page.Url.Contains("/Manage");

                r.Verify("メニューのトップへ移る", moved,
                    "移る", moved ? "移った（" + new Uri(page.Url).AbsolutePath + "）" : "**移らない**");

                r.Step("(5) form_post の応答の画面が、RP の redirect_uri へ自動で送る（autosubmit.js）");

                Dictionary<string, string> q = new Dictionary<string, string>()
                {
                    { "response_type", "code" },
                    { "response_mode", "form_post" },
                    { "client_id", reg.ClientId },
                    { "scope", "openid email" },
                    { "state", "rt5762" },
                    { "nonce", "rt5762-nonce" },
                    { "redirect_uri", reg.RedirectUri }
                };

                await page.GotoAsync(target.Url("/authorize?" + IdPClient.BuildQuery(q)),
                    new PageGotoOptions() { WaitUntil = WaitUntilState.Commit });

                deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                while (posted == null && DateTime.UtcNow < deadline)
                {
                    try
                    {
                        //  同意の画面が出れば許可する（RT-457.3 と同じ）。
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

                bool autoPosted = posted != null && posted.ContainsKey("code") && posted.ContainsKey("state") && posted["state"] == "rt5762";

                r.Verify("RP の redirect_uri へ code と state が POST で届く", autoPosted,
                    "届く", autoPosted ? "届いた" : "**届かない**（" + page.Url + "）");

                //  **RP の受け口への移動が確定するまで待ってから、次の移動を始める**（#466 と同じ。#622）。
                //  受け口への POST を経路で受けた時点では、ブラウザの移動はまだ確定していない。
                //  **すぐに次の移動を始めると**、通しの負荷で受け口への移動が後から確定したとき、
                //  次の移動が「別の移動に割り込まれた」として例外になる（RT-457.3・RT-457.2 で落ちた。ここでは落ちていない）。
                //  **届かなかったときは待たない**（上の検証で落ち、手順 (6) は別に測る）。
                if (posted != null)
                {
                    deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

                    while (!page.Url.StartsWith(reg.RedirectUri, StringComparison.OrdinalIgnoreCase) && DateTime.UtcNow < deadline)
                    {
                        await Task.Delay(100);
                    }

                    Assert.True(page.Url.StartsWith(reg.RedirectUri, StringComparison.OrdinalIgnoreCase),
                        "前提: ページが RP の受け口へ移ること（" + page.Url + "）");

                    await page.WaitForLoadStateAsync(LoadState.Load);
                }

                r.Step("(6) 自己テストの Implicit の画面（implicitclient.js）");

                await WebUi.GotoAsync(page, target.Url("/Account/OAuth2ImplicitGrantClient") + "#state=rt5762&x=1");

                //  **`WaitForFunctionAsync` は CSP の下で断られる**ので、`WebUi.WaitUntilAsync` で待つ。
                bool shown = await WebUi.WaitUntilAsync(page,
                    "() => (document.getElementById('debug') || {}).textContent.indexOf('Objected fragment') >= 0",
                    WaitSeconds * 1000);

                r.Verify("#debug にフラグメントが出る", shown,
                    "出る", shown ? "出た" : "**出ない**");

                r.Step("(7) ここまでの画面で、CSP の違反が出ていない");

                //  **違反の報告は非同期で出る**ので、少し待ってから数える。
                await Task.Delay(1000);

                string[] seen;

                lock (violations) { seen = violations.ToArray(); }

                r.Verify("CSP の違反の数", seen.Length == 0,
                    "0", seen.Length == 0 ? "0" : seen.Length + " 件：" + string.Join(" / ", seen.Take(5)));

                r.Done();
            }
        }

        #endregion
    }
}
