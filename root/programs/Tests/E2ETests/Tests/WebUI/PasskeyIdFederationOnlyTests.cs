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
//* クラス名        ：PasskeyIdFederationOnlyTests
//* クラス日本語名  ：RT-639.3 ID 連携だけでサインインさせるドメインの利用者は、パスキーでサインインできない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#639）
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

namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-639.3 **ID 連携だけでサインインさせるドメインの利用者は、パスキー（WebAuthn）でサインインできない**（#639）。
    /// </summary>
    /// <remarks>
    /// **パスキーも ID 連携を伴わない**ので、上流の側の認証（2FA・無効化）を越えさせない。**assertion の検証の後に、理由を出して断る。**
    ///
    /// **そのドメインの利用者は、パスワードでサインインできない**ので、パスキーを登録できない。
    /// **ほかのドメインのメアドで作ってパスキーを登録し、管理画面でメアドをそのドメインに変えてから**、パスキーでサインインする。
    /// **対照に、変える前は同じパスキーで入れる**ことも測る（断ったのはドメインのためで、パスキーの不備ではない）。
    ///
    /// **ブラウザ（仮想の認証器）で測る**（RT-569.2 と同じ）。**net10.0 版だけ**（net48 版には WebAuthn の口が無い。#137）。
    /// </remarks>
    public class PasskeyIdFederationOnlyTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PasskeyIdFederationOnlyTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-639.3 ID 連携だけでサインインさせるドメインの利用者は、パスキーでサインインできない</summary>
        /// <param name="targetKey">core</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(CoreOnly))]
        public async Task RT63903_ID連携だけのドメインの利用者はパスキーでサインインできない(string targetKey)
        {
            IdFederationOnlyDomainTests.SkipIfNotConfigured();

            TargetInfo target = TestEnv.Target(targetKey);

            TestReport r = this.Report("RT-639.3",
                "ID 連携だけでサインインさせるドメインの利用者は、パスキーでサインインできず、理由が出る",
                "**パスキーも ID 連携を伴わない**ので、上流の側の認証（2FA・無効化）を越えさせない（#639）。"
                + "**assertion の検証の後に、サインインさせずに理由を出す。**"
                + "**対照に、メアドをそのドメインに変える前は、同じパスキーで入れる。**",
                "設計：AccountLink.MaySignInWithoutIdFederation の remarks / #639");

            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6393_"))
            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                IPage page = await context.NewPageAsync();
                string password = target.Config.Get("TestUserPWD");

                r.Observe("使っているブラウザ", session.Channel);
                r.Target("POST /Account/Login（WebAuthn。" + target.BaseUrl + "。利用者は使い捨て）");

                r.Step("(1) 仮想の認証器を付け、ほかのドメインのメアドのまま、パスキーを登録する（使えないブラウザでは Skip）");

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

                Assert.True(await PasskeyIdFederationOnlyTests.WaitUntilAsync(page, "/Manage/AddWebAuthnData", 60, null),
                    "前提: パスキーを登録できること（" + page.Url + "）");

                r.Step("(2) 対照：メアドを変える前は、パスキーでサインインできる");

                bool before = (await PasskeyIdFederationOnlyTests.SignInWithPasskeyAsync(context, page, target, user.UserName)).SignedIn;

                r.Verify("ほかのドメインのメアドなら、パスキーでサインインする", before,
                    "サインインする", before ? "サインインした" : "**サインインしなかった（" + page.Url + "）**");

                r.Step("(3) 管理画面で、メアドを ID 連携だけでサインインさせるドメイン（" + IdFederationOnlyDomainTests.Domain + "）に変える");

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();

                    string id = UsersAdmin.FindId(await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync(), user.UserName);

                    Assert.False(string.IsNullOrEmpty(id), "前提: 管理画面の一覧に " + user.UserName + " が在ること");

                    HttpResponseMessage edited = await UsersAdmin.EditAsync(admin, id, user.UserName,
                        user.UserName + "@" + IdFederationOnlyDomainTests.Domain, "User");

                    Assert.True((int)edited.StatusCode == 302 || (int)edited.StatusCode == 303,
                        "前提: 管理画面でメアドを変えられること（HTTP " + (int)edited.StatusCode + "）");
                }

                r.Step("(4) 同じパスキーでサインインする");

                (bool SignedIn, bool ReasonShown) after = await PasskeyIdFederationOnlyTests.SignInWithPasskeyAsync(context, page, target, user.UserName);
                r.Verify("ID 連携だけでサインインさせるドメインのメアドなら、パスキーでサインインしない", !after.SignedIn,
                    "サインインしない", after.SignedIn ? "**サインインした**" : "サインインしない");

                // **理由は、保護された画面を開く前の画面（パスキーの結果）で読んである**
                r.Verify("ID 連携でサインインするよう、理由を出す", after.ReasonShown,
                    "SignInOnlyByIdFederation の文面", after.ReasonShown ? "出た" : "**出ない**");

                r.Done();
            }
        }

        /// <summary>Cookie を消して、サインインの画面からパスキーでサインインし、保護された画面が開くかを返す</summary>
        /// <param name="context">IBrowserContext</param>
        /// <param name="page">IPage</param>
        /// <param name="target">TargetInfo</param>
        /// <param name="userName">利用者名</param>
        /// <returns>サインインしたか、サインインの画面に理由が出たか</returns>
        private static async Task<(bool SignedIn, bool ReasonShown)> SignInWithPasskeyAsync(IBrowserContext context, IPage page, TargetInfo target, string userName)
        {
            await context.ClearCookiesAsync();
            await WebUi.GotoAsync(page, target.Url("/Account/Login"));
            await page.FillAsync("#Email", userName);
            await page.ClickAsync("#webauthn_signin");

            //  **断られたときは、URL が変わらず、画面に理由が出る**ので、それが出たら待つのをやめる。
            bool left = await PasskeyIdFederationOnlyTests.WaitUntilAsync(page, "/Account/Login", 30, IdFederationOnlyDomainTests.ShowsReason);

            string content = "";

            try
            {
                content = await page.ContentAsync();
            }
            catch (PlaywrightException)
            {
            }

            bool reasonShown = IdFederationOnlyDomainTests.ShowsReason(content);

            await WebUi.GotoAsync(page, target.Url("/Manage/Index"));

            return (left && !page.Url.Contains("/Account/Login"), reasonShown);
        }

        /// <summary>そのパスの画面から移るまで待つ</summary>
        /// <param name="page">IPage</param>
        /// <param name="path">パス</param>
        /// <param name="seconds">待つ秒数</param>
        /// <param name="stop">画面がこれに当たったら、移らなかったとして待つのをやめる（null なら見ない）</param>
        /// <returns>移ったら true</returns>
        private static async Task<bool> WaitUntilAsync(IPage page, string path, int seconds, Func<string, bool> stop)
        {
            //  **`WaitForURLAsync` を使わず、`page.Url` を見る**（#325。`WebUi.SignInAsync` と同じ）。
            DateTime deadline = DateTime.UtcNow.AddSeconds(seconds);

            while (page.Url.Contains(path))
            {
                if (deadline < DateTime.UtcNow)
                {
                    return false;
                }

                if (stop != null)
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

                    if (stop(content))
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
    }
}
