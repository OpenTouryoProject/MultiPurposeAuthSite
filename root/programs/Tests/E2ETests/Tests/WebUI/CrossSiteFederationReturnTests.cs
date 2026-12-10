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
//*  2026/12/04  玄人 幸道         上流のページの差し替えをやめ、下流を 127.0.0.1 で開いて別のサイトにした（#465）
//*  2026/12/04  玄人 幸道         戻りが無くて落ちたとき、画面の出来事と状態を報告書に残すようにした（#468）
//*  2026/12/10  玄人 幸道         戻りの印をヘッダを控えた後に立て、上流のボタンはスクリプトが動いてから押す（送信が出なければ押し直す）ようにした（#509）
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
    /// RT-449 ID 連携の上流が別のサイトにあっても、戻り（OIDC の form_post・SAML2 の POST）でサインインできる。
    /// </summary>
    /// <remarks>
    /// **E2E の上流（`container/E2E`）は `https://localhost:44301` で、`localhost` の下流（44300・44302）と同じサイトである**（`SameSite` の「サイト」はポートを含まない）。
    /// **「別のサイト」のケースは、`127.0.0.1` で開いた下流**（`TestEnv.CrossSiteKey`。`test.ps1 -Launch` が起動する）**で回す。**
    /// 上流の本物の自動送信のページが、別のサイトの下流の戻り口へ POST する（ブラウザは `SameSite` の決まりで Cookie を選ぶ）。
    /// 対照として、`localhost` の下流（同じサイト）の連携も回す。
    ///
    /// - **以前は、上流の自動送信のページを Playwright の経路で横取りし、架空の別のサイトのページから送らせていた**（#465 でやめた）。
    ///   経路の中で追ったリダイレクトの `Set-Cookie` がブラウザに渡らず、Linux の CI で、本物のフローには無い理由で落ちた（#457）
    /// </remarks>
    public class CrossSiteFederationReturnTests : TargetTestBase
    {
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
        /// <param name="crossSite">上流と別のサイトの下流（127.0.0.1）で回すか</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT449_1_上流が別のサイトでもID連携の戻りでサインインできる(
            string targetKey, string protocol, bool crossSite)
        {
            //  **別のサイトのケースは、127.0.0.1 の下流で回す**（#465）。起動していなければ Skip する。
            string key = crossSite ? TestEnv.CrossSiteKey(targetKey) : targetKey;
            TargetInfo target = this.ReachableTarget(key);

            string origin;

            using (IdPClient probe = this.Client(key))
            {
                origin = await IdFederation.SkipIfUpstreamIsDownAsync(probe);
            }

            string targetOrigin = new Uri(target.BaseUrl).GetLeftPart(UriPartial.Authority);

            TestReport r = this.Report("RT-449.1",
                "ID 連携の上流が別のサイトにあっても、戻りでサインインできる（" + protocol + "・"
                + (crossSite ? "別のサイト" : "同じサイト（対照）") + "）",
                "**上流からの戻りは、上流のサイトから始まる POST** である。**途中の状態を、その POST でも送られる Cookie（`SameSite=None; Secure`）に置いているか**"
                + "（以前はセッションに置き、セッションの Cookie（net10.0 は `Strict`、net48 は `Lax`）が送られずに失敗した）",
                "#449");

            r.Target(target.DisplayName + "（" + target.BaseUrl + "）← 上流 " + origin);

            string endpointPath = protocol == "oidc"
                ? "/Account/IDFederationRedirectEndPoint"
                : Saml2Federation.AcsActionPath;

            string returnCookie = null;
            string returnOrigin = null;
            bool returned = false;

            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                r.Observe("使っているブラウザ", session.Channel);

                //  **戻りの要求に付いた Cookie と、送り元（Origin）を控える。**
                await context.RouteAsync(targetOrigin + "/**", async route =>
                {
                    if (new Uri(route.Request.Url).AbsolutePath.Equals(endpointPath, StringComparison.OrdinalIgnoreCase))
                    {
                        //  **印は、ヘッダを控えた後に立てる**（#509）。**先に立てると、待ちのループが `Origin` を読む前に進み、
                        //    「送り元が上流でない（Origin: 空）」で落ちた**（値がまだ null だった）。
                        Dictionary<string, string> headers = await route.Request.AllHeadersAsync();
                        returnCookie = headers.ContainsKey("cookie") ? headers["cookie"] : "";
                        returnOrigin = headers.ContainsKey("origin") ? headers["origin"] : "（無い）";
                        returned = true;
                    }

                    await route.ContinueAsync();
                });

                IPage page = await context.NewPageAsync();

                //  **落ちたときの手掛かりを控える**（#468。まれにしか落ちないので、落ちた時点で残す）。
                PageDiagnostics diag = new PageDiagnostics(page);

                r.Step("(1) 下流のサインインの画面から、ID 連携（" + protocol + "）を始める");

                await WebUi.GotoAsync(page, target.Url("/Account/Login"));
                await page.FillAsync("#Email", TestEnv.TestUserName(key));
                await page.ClickAsync(protocol == "oidc" ? "#id_federation_signin" : "#id_federation_saml2_signin");

                await WaitUntilAsync(() => page.Url.StartsWith(origin));

                IReadOnlyList<BrowserContextCookiesResult> cookies = await context.CookiesAsync(new[] { target.BaseUrl });

                r.Observe("下流の Cookie（名前・SameSite）",
                    string.Join(" / ", cookies.Select(c => c.Name + "=" + c.SameSite)));

                r.Step("(2) 上流でサインインする（同意の画面が出れば許可する）。上流の自動送信のページが、下流の戻り口へ POST する");

                await page.Locator("#Email").WaitForAsync();
                await page.FillAsync("#Email", TestEnv.UpstreamUserName);
                await page.FillAsync("#Password", target.Config.Get("TestUserPWD"));
                //  **上流の画面にはリダイレクトで移ったので、スクリプトが動いてから押す**（送信が出なければ押し直す。#509）。
                if (await WebUi.ClickToSendAsync(page, "#normal_signin", diag, "上流の #normal_signin"))
                {
                    r.Note("上流の #normal_signin を押しても要求が出ず、押し直した（#509）");
                }

                DateTime deadline = DateTime.UtcNow.AddSeconds(WaitSeconds * 2);

                while (!returned && DateTime.UtcNow < deadline)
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

                //  **戻りの POST が、上流のサイトから送られたことを確かめる**（別のサイトのケースで、同じサイトの連携を測っただけにならないように）。
                //  **サイトはホストで見る**（ポートを含まない）。**送り元は Origin で見る**（ブラウザが付ける。フォームの POST には付く）。
                bool otherSite = !string.Equals(new Uri(target.BaseUrl).Host, new Uri(origin).Host, StringComparison.OrdinalIgnoreCase);
                bool fromUpstream = returned && string.Equals(returnOrigin, origin, StringComparison.OrdinalIgnoreCase);

                if (!returned) await diag.NoteAsync(r, page);

                r.Verify("前提：戻りの POST を、上流のページから送った", fromUpstream,
                    "送った", !returned ? "**戻りの要求が無い**（" + page.Url + "）" : (fromUpstream ? "送った" : "**送り元が上流でない**（Origin: " + returnOrigin + "）"));

                r.Verify("前提：下流と上流のサイトの関係が、ケースのとおり（別のサイト・同じサイト）", otherSite == crossSite,
                    crossSite ? "別のサイト" : "同じサイト",
                    (otherSite ? "別のサイト" : "同じサイト") + "（" + new Uri(target.BaseUrl).Host + " / " + new Uri(origin).Host + "）");

                Assert.True(fromUpstream && otherSite == crossSite, "前提: 戻りの POST を上流から送り、サイトの関係が測りたい形であること");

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
