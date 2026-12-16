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
//* クラス名        ：WebAuthnProgressTests
//* クラス日本語名  ：RT-548.2 WebAuthn の登録とサインインで、画面の中の進み具合の表示が出る（第三者のスクリプトなしで）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規（#548）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using Microsoft.Playwright;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.WebUI</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-548.2 **WebAuthn の登録とサインインを、ブラウザ（仮想の認証器）で通す**（#548）。
    /// </summary>
    /// <remarks>
    /// **以前は、キーに触れるまでの待ちと登録の成功を、第三者の CDN から読んだ SweetAlert のダイアログで出していた。**
    /// **#548 で依存を外し、`ffWebauthn.js` が画面の中に出す表示（`#webauthn-progress`）にした。**
    ///
    /// **WebAuthn の E2E（`RT-137.*` など）は HttpClient で直に送るので、`ffWebauthn.js` を通らない。**
    /// **置き換えた表示が動くことは、ブラウザでしか測れない**ので、ここで測る。
    /// **認証器は Chrome DevTools Protocol の仮想の認証器**（`WebAuthn.addVirtualAuthenticator`）で、
    /// **使えないブラウザでは Skip する。**
    ///
    /// **表示は一瞬で消えることがある**（仮想の認証器はすぐに応える）ので、
    /// **画面の変化を `sessionStorage` に書き残すスクリプトを、各画面の読み込みの前に入れて読む。**
    ///
    /// **利用者は使い捨て**（`ThrowawayUser`。資格情報を共有の利用者に残さない）。**net10.0 版だけ**（net48 版には WebAuthn の口が無い。#137）。
    /// </remarks>
    public class WebAuthnProgressTests : TargetTestBase
    {
        /// <summary>`#webauthn-progress` の見出しを、`sessionStorage` に書き残す</summary>
        private const string RecordScript =
            "(() => {"
            + " const seen = new Set();"
            + " const record = () => {"
            + "  const box = document.getElementById('webauthn-progress');"
            + "  if (!box) { return; }"
            + "  const head = box.querySelector('strong');"
            + "  const text = head ? head.textContent : '';"
            + "  if (seen.has(text)) { return; }"
            + "  seen.add(text);"
            + "  try { sessionStorage.setItem('rt548', (sessionStorage.getItem('rt548') || '') + text + '|'); } catch (e) { }"
            + " };"
            + " new MutationObserver(record).observe(document, { childList: true, subtree: true });"
            + "})();";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public WebAuthnProgressTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-548.2 WebAuthn の登録とサインインで、画面の中の進み具合の表示が出る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(CoreOnly))]
        public async Task RT54802_WebAuthnの進み具合を画面の中に出す(string targetKey)
        {
            // **対象が起動していなければ Skip する**（Client が確かめ、種データも作らせる）。
            using (IdPClient probe = this.Client(targetKey)) { }

            TargetInfo target = TestEnv.Target(targetKey);
            Uri origin = new Uri(target.BaseUrl);
            string authority = origin.GetLeftPart(UriPartial.Authority);

            TestReport r = this.Report("RT-548.2",
                "WebAuthn の登録とサインインで、キーに触れるまでの待ちと登録の成功を、画面の中に出す（第三者のスクリプトなしで）",
                "**以前は、第三者の CDN から読んだ SweetAlert のダイアログで出していた**（#548）。"
                + "**依存を外して画面の中の表示にしたので、置き換えた表示で登録とサインインが通ることを、ブラウザで確かめる。**"
                + "**HttpClient の E2E は `ffWebauthn.js` を通らない。**",
                "RFC 9700 §4.2.4 / #548");

            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt548_"))
            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                IPage page = await context.NewPageAsync();

                List<string> thirdParty = new List<string>();
                List<string> pageErrors = new List<string>();

                page.Request += (_, req) =>
                {
                    Uri uri;
                    if (Uri.TryCreate(req.Url, UriKind.Absolute, out uri)
                        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
                        && !string.Equals(uri.GetLeftPart(UriPartial.Authority), authority, StringComparison.OrdinalIgnoreCase))
                    {
                        lock (thirdParty) { thirdParty.Add(req.Url); }
                    }
                };

                page.PageError += (_, error) => { lock (pageErrors) { pageErrors.Add(error); } };

                await context.AddInitScriptAsync(WebAuthnProgressTests.RecordScript);

                r.Observe("使っているブラウザ", session.Channel);
                r.Target("GET /Manage/AddWebAuthnData・/Account/Login（" + target.BaseUrl + "。利用者は使い捨て）");

                r.Step("(1) 仮想の認証器を付ける（使えないブラウザでは Skip）");

                try
                {
                    ICDPSession cdp = await context.NewCDPSessionAsync(page);

                    await cdp.SendAsync("WebAuthn.enable", new Dictionary<string, object>() { { "enableUI", false } });
                    await cdp.SendAsync("WebAuthn.addVirtualAuthenticator", new Dictionary<string, object>()
                    {
                        {
                            "options", new Dictionary<string, object>()
                            {
                                { "protocol", "ctap2" },
                                { "transport", "usb" },
                                { "hasResidentKey", true },
                                { "hasUserVerification", true },
                                { "isUserVerified", true },
                                { "automaticPresenceSimulation", true }
                            }
                        }
                    });
                }
                catch (PlaywrightException e)
                {
                    Skip.If(true, "仮想の認証器を付けられません（" + e.Message.Split('\n')[0].Trim() + "）。");
                }

                r.Step("(2) サインインして、WebAuthn の登録の画面で、パスワードを入れて登録する");

                string password = target.Config.Get("TestUserPWD");

                await WebUi.SignInAsync(page, target, user.UserName, password);
                await WebUi.GotoAsync(page, target.Url("/Manage/AddWebAuthnData"));

                await page.FillAsync("#password", password);
                await page.ClickAsync("#register-button");

                //  **登録の成功を 2 秒出してから、フォームを送り、登録の画面から移る。**
                bool registered = await WebAuthnProgressTests.WaitUntilLeftAsync(page, "/Manage/AddWebAuthnData", 60);

                string registerLog = await WebAuthnProgressTests.ReadLogAsync(page);

                r.Verify("登録の画面から移る（登録が済む）", registered,
                    "移る", registered ? "移った（" + page.Url + "）" : "**移らなかった（" + page.Url + "）**");

                r.Verify("キーに触れるまでの待ちを、画面の中に出す", registerLog.Contains("Registering..."),
                    "Registering...", "出た表示：" + registerLog);

                r.Verify("登録の成功を、画面の中に出す", registerLog.Contains("Registration Successful!"),
                    "Registration Successful!", "出た表示：" + registerLog);

                r.Step("(3) サインアウトした状態（Cookie を消す）で、サインインの画面から WebAuthn でサインインする");

                await context.ClearCookiesAsync();
                await page.EvaluateAsync("() => sessionStorage.removeItem('rt548')");

                await WebUi.GotoAsync(page, target.Url("/Account/Login"));
                await page.FillAsync("#Email", user.UserName);
                await page.ClickAsync("#webauthn_signin");

                bool left = await WebAuthnProgressTests.WaitUntilLeftAsync(page, "/Account/Login", 60);

                string signInLog = await WebAuthnProgressTests.ReadLogAsync(page);

                await WebUi.GotoAsync(page, target.Url("/Manage/Index"));

                bool signedIn = !page.Url.Contains("/Account/Login");

                r.Verify("WebAuthn でサインインできる", left && signedIn,
                    "サインインする", (left && signedIn) ? "サインインした" : "**サインインしなかった（" + page.Url + "）**");

                r.Verify("キーに触れるまでの待ちを、画面の中に出す（サインイン）", signInLog.Contains("Logging In..."),
                    "Logging In...", "出た表示：" + signInLog);

                r.Step("(4) 第三者のオリジンへの要求と、画面のスクリプトの例外が無いことを確かめる");

                r.Verify("第三者のオリジンへ要求しない", thirdParty.Count == 0,
                    "無い", (thirdParty.Count == 0) ? "無かった" : "**" + string.Join(" / ", thirdParty) + "**");

                r.Verify("画面のスクリプトで例外が起きない", pageErrors.Count == 0,
                    "無い", (pageErrors.Count == 0) ? "無かった" : "**" + string.Join(" / ", pageErrors) + "**");

                r.Done();
            }
        }

        /// <summary>そのパスの画面から移るまで待つ</summary>
        /// <param name="page">IPage</param>
        /// <param name="path">パス</param>
        /// <param name="seconds">待つ秒数</param>
        /// <returns>移ったら true</returns>
        private static async Task<bool> WaitUntilLeftAsync(IPage page, string path, int seconds)
        {
            //  **`WaitForURLAsync` を使わず、`page.Url` を見る**（#325。`WebUi.SignInAsync` と同じ）。
            DateTime deadline = DateTime.UtcNow.AddSeconds(seconds);

            while (page.Url.Contains(path))
            {
                if (deadline < DateTime.UtcNow)
                {
                    return false;
                }

                await Task.Delay(200);
            }

            await page.Locator("body").WaitForAsync(
                new LocatorWaitForOptions { State = WaitForSelectorState.Attached });

            return true;
        }

        /// <summary>書き残した表示を読む</summary>
        /// <param name="page">IPage</param>
        /// <returns>見出しを「|」でつないだもの</returns>
        private static async Task<string> ReadLogAsync(IPage page)
        {
            try
            {
                return await page.EvaluateAsync<string>("() => sessionStorage.getItem('rt548') || ''");
            }
            catch (PlaywrightException e)
            {
                return "（読めなかった : " + e.Message.Split('\n')[0].Trim() + "）";
            }
        }
    }
}
