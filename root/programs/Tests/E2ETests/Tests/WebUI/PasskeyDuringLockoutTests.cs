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
//* クラス名        ：PasskeyDuringLockoutTests
//* クラス日本語名  ：RT-569.2 ロックアウトの間も、パスキーでサインインできる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#569）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

using Microsoft.Playwright;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Issues;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.WebUI</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-569.2 **ロックアウトの間も、パスキー（WebAuthn）でサインインできる**（#569）。
    /// </summary>
    /// <remarks>
    /// **以前は、ロックアウトの間はパスキーのサインインも断っていた**ので、
    /// **利用者名を知る者が、わざとパスワードを間違えて、ほかの利用者を締め出せた**（脅威の一覧の THR-MPAS-BF-4）。
    /// **パスキーは利用者の確認が必須の、当てられない要素**（#561）なので、ロックアウトの間も通す。
    ///
    /// **ロックアウトは短い**（通しは `DefaultAccountLockoutTimeSpanFromSeconds` が 5 秒。`test.ps1`）。
    /// **パスキーでサインインした後に、正しいパスワードがまだロックアウトで断られることを確かめ、**
    /// **断られなければ（窓を過ぎていれば）数え直す**（#331 の `LockoutWindow` と同じ考え）。
    ///
    /// **ブラウザ（仮想の認証器）で測る**（RT-548.2 と同じ）。**net10.0 版だけ**（net48 版には WebAuthn の口が無い。#137）。
    /// </remarks>
    public class PasskeyDuringLockoutTests : TargetTestBase
    {
        /// <summary>ロックアウトの画面の印（Views/Shared/Lockout.cshtml。両アプリ共通。サインインの画面・エラー画面には無い）</summary>
        private const string LockoutMarker = "<hgroup>";

        /// <summary>測り直す回数の上限</summary>
        private const int MaxRounds = 3;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PasskeyDuringLockoutTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-569.2 ロックアウトの間も、パスキーでサインインできる</summary>
        /// <param name="targetKey">core</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(CoreOnly))]
        public async Task RT56902_ロックアウトの間もパスキーでサインインできる(string targetKey)
        {
            int max = 0;

            using (IdPClient probe = this.Client(targetKey))
            {
                max = PasskeyDuringLockoutTests.SettingOf(probe, "MaxFailedAccessAttemptsBeforeLockout", 0);
            }

            Skip.If(max <= 0, "MaxFailedAccessAttemptsBeforeLockout が 0（数えない配備）です。");
            Skip.If(50 < max, "MaxFailedAccessAttemptsBeforeLockout が " + max + " 回で、ロックさせるには多すぎます。");

            TargetInfo target = TestEnv.Target(targetKey);

            TestReport r = this.Report("RT-569.2",
                "パスワードの失敗でロックアウトされている間も、パスキーでサインインできる",
                "**以前は、ロックアウトの間はパスキーのサインインも断っていた**ので、"
                + "**利用者名を知る者が、わざと間違えてほかの利用者を締め出せた。**"
                + "**パスキーは利用者の確認が必須の、当てられない要素なので、ロックアウトの間も通す。**",
                "OWASP ASVS 5.0.0 6.3.1 / #569");

            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt5692_"))
            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                IPage page = await context.NewPageAsync();
                string password = target.Config.Get("TestUserPWD");

                r.Observe("使っているブラウザ", session.Channel);
                r.Target("POST /Account/Login（WebAuthn。" + target.BaseUrl + "。利用者は使い捨て。失敗 " + max + " 回でロックアウト）");

                r.Step("(1) 仮想の認証器を付け、パスキーを登録する（使えないブラウザでは Skip）");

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

                await WebUi.SignInAsync(page, target, user.UserName, password);
                await WebUi.GotoAsync(page, target.Url("/Manage/AddWebAuthnData"));
                await page.FillAsync("#password", password);
                await page.ClickAsync("#register-button");

                bool registered = await PasskeyDuringLockoutTests.WaitUntilLeftAsync(page, "/Manage/AddWebAuthnData", 60);

                Assert.True(registered, "前提: パスキーを登録できること（" + page.Url + "）");

                bool lockedBefore = false;
                bool signedIn = false;
                bool lockedAfter = false;
                int round = 0;

                do
                {
                    round++;

                    r.Step("(2) パスワードを間違えて、ロックアウトさせる（" + round + " 回目）");

                    lockedBefore = false;

                    using (IdPClient attacker = this.Client(targetKey))
                    {
                        for (int i = 0; i < max + 5 && !lockedBefore; i++)
                        {
                            using (HttpResponseMessage res = await AccountFlowTests.PostLoginAsync(
                                attacker, user.UserName, "wrong-password-569"))
                            {
                                lockedBefore = (await res.Content.ReadAsStringAsync()).Contains(PasskeyDuringLockoutTests.LockoutMarker);
                            }
                        }
                    }

                    if (!lockedBefore)
                    {
                        continue;
                    }

                    r.Step("(3) サインアウトした状態（Cookie を消す）で、サインインの画面からパスキーでサインインする");

                    await context.ClearCookiesAsync();
                    await WebUi.GotoAsync(page, target.Url("/Account/Login"));
                    await page.FillAsync("#Email", user.UserName);
                    await page.ClickAsync("#webauthn_signin");

                    //  **断られたとき（ロックアウトの画面）は、URL が変わらない**ので、その画面が出たら待つのをやめる
                    //    （**待ち続けると、ロックアウトの窓を過ぎて、断られた理由を測れない**）。
                    bool left = await PasskeyDuringLockoutTests.WaitUntilLeftAsync(page, "/Account/Login", 30,
                        PasskeyDuringLockoutTests.LockoutMarker);

                    await WebUi.GotoAsync(page, target.Url("/Manage/Index"));
                    signedIn = left && !page.Url.Contains("/Account/Login");

                    r.Step("(4) 正しいパスワードが、まだロックアウトで断られることを確かめる（断られなければ窓を過ぎたので、測り直す）");

                    using (IdPClient checker = this.Client(targetKey))
                    using (HttpResponseMessage res = await AccountFlowTests.PostLoginAsync(checker, user.UserName, password))
                    {
                        lockedAfter = (await res.Content.ReadAsStringAsync()).Contains(PasskeyDuringLockoutTests.LockoutMarker);
                    }
                }
                while (!(lockedBefore && lockedAfter) && round < PasskeyDuringLockoutTests.MaxRounds);

                r.Observe("測った回数", round.ToString(), "**ロックアウトの窓の中で測れるまで、" + PasskeyDuringLockoutTests.MaxRounds + " 回まで測り直す**");

                r.Verify("パスワードの失敗でロックアウトされる（前提）", lockedBefore,
                    "ロックアウトの画面", lockedBefore ? "ロックアウトの画面" : "**ロックアウトされなかった**");

                r.Verify("パスキーのサインインの後も、正しいパスワードはロックアウトで断られる（ロックアウトの間に測った）", lockedAfter,
                    "ロックアウトの画面", lockedAfter ? "ロックアウトの画面" : "**断られなかった（窓を過ぎた）**");

                r.Verify("ロックアウトの間も、パスキーでサインインできる", signedIn,
                    "サインインする", signedIn ? "サインインした" : "**サインインしなかった（" + page.Url + "）**");

                r.Done();
            }
        }

        /// <summary>そのパスの画面から移るまで待つ</summary>
        /// <param name="page">IPage</param>
        /// <param name="path">パス</param>
        /// <param name="seconds">待つ秒数</param>
        /// <param name="stopMarker">この文字列が画面に出たら、移らなかったとして待つのをやめる（null なら見ない）</param>
        /// <returns>移ったら true</returns>
        private static async Task<bool> WaitUntilLeftAsync(IPage page, string path, int seconds, string stopMarker = null)
        {
            //  **`WaitForURLAsync` を使わず、`page.Url` を見る**（#325。`WebUi.SignInAsync` と同じ）。
            DateTime deadline = DateTime.UtcNow.AddSeconds(seconds);

            while (page.Url.Contains(path))
            {
                if (deadline < DateTime.UtcNow)
                {
                    return false;
                }

                if (stopMarker != null)
                {
                    string content = "";

                    try
                    {
                        content = await page.ContentAsync();
                    }
                    catch (PlaywrightException)
                    {
                        //  **移る途中は読めないことがある**（次の回で読み直す）。
                    }

                    if (content.Contains(stopMarker))
                    {
                        return false;
                    }
                }

                await Task.Delay(200);
            }

            await page.Locator("body").WaitForAsync(
                new LocatorWaitForOptions { State = WaitForSelectorState.Attached });

            return true;
        }

        /// <summary>この配備の設定値（環境変数が構成ファイルより強い）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="key">設定キー</param>
        /// <param name="fallback">読めなかったときの値</param>
        /// <returns>値</returns>
        private static int SettingOf(IdPClient client, string key, int fallback)
        {
            string value = Environment.GetEnvironmentVariable(key);

            if (string.IsNullOrEmpty(value))
            {
                value = client.Config.Get(key);
            }

            int parsed = 0;
            return int.TryParse(value ?? "", out parsed) ? parsed : fallback;
        }
    }
}
