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
//* クラス名        ：PasskeyTwoFactorRequirementTests
//* クラス日本語名  ：RT-569.5 2FA を求める利用者でも、パスキーでサインインしたセッションは先へ進める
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
using System.Globalization;
using System.Text.Json;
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
    /// RT-569.5 **2FA を求める利用者（`RequireTwoFactorFor`）でも、パスキーでサインインしたセッションは、多要素として先へ進める**（#569）。
    /// </summary>
    /// <remarks>
    /// **印はチケットのプロパティに置く**（`TwoFactorRequirement.SignedInWithKey`）。**クレームに置くと、SecurityStamp の確かめで作り直されて消える**ので、
    /// **確かめの間隔を過ぎた後も通ることを測る。**
    ///
    /// **`RequireTwoFactorFor=all` で単独で回す**（通しでは Skip）：
    ///
    ///     $env:RequireTwoFactorFor = 'all'
    ///     .\2_RunAllTests.ps1 -Launch -NoNetFx -Filter "FullyQualifiedName~TwoFactorRequirementTests"
    ///
    /// **種データのテスト利用者に、仮想の認証器でパスキーを登録し、終わったら消す**（使い捨ての利用者は、2FA を求められた管理者が作れない）。
    /// **net10.0 版だけ**（net48 版には WebAuthn の口が無い。#137）。
    /// </remarks>
    public class PasskeyTwoFactorRequirementTests : TargetTestBase
    {
        /// <summary>確かめの間隔に足す余裕（秒）</summary>
        private const int MarginSeconds = 5;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PasskeyTwoFactorRequirementTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-569.5 2FA を求める利用者でも、パスキーでサインインしたセッションは先へ進める</summary>
        /// <param name="targetKey">core</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(CoreOnly))]
        public async Task RT56905_2FAを求める利用者でもパスキーのセッションは先へ進める(string targetKey)
        {
            int interval = 10;

            using (IdPClient probe = this.Client(targetKey))
            {
                Skip.IfNot(TwoFactorRequirementTests.ScopeOf(probe) == "all",
                    "RequireTwoFactorFor が all でありません（通しは none で回す。$env:RequireTwoFactorFor = 'all' で単独で回して測る）。");

                int seconds;
                interval = int.TryParse(probe.Config.Get("SecurityStampValidateIntervalFromSeconds"),
                    NumberStyles.Integer, CultureInfo.InvariantCulture, out seconds) && seconds >= 0 ? seconds : 10;
            }

            Skip.If(60 < interval, "SecurityStampValidateIntervalFromSeconds が " + interval + " 秒で、待つには長すぎます。");

            TargetInfo target = TestEnv.Target(targetKey);
            string userName = TestEnv.TestUserName(targetKey);
            string password = target.Config.Get("TestUserPWD");

            TestReport r = this.Report("RT-569.5",
                "2FA を求める利用者（RequireTwoFactorFor=all）でも、パスキーでサインインしたセッションは、2FA を有効にしなくても先へ進め、"
                + "SecurityStamp の確かめの間隔を過ぎた後も進める",
                "**パスキーは利用者の確認が必須の、持ち物の要素**（#561）なので、パスキーのセッションは多要素として扱う。"
                + "**印はチケットのプロパティに置く**（クレームは SecurityStamp の確かめで作り直されて消える）。",
                "OWASP ASVS 5.0.0 6.3.3 / #569");

            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                IPage page = await context.NewPageAsync();
                ICDPSession cdp = null;
                string authenticatorId = null;

                r.Observe("使っているブラウザ", session.Channel);
                r.Target("GET /Manage/ConsentGrants（" + target.BaseUrl + "。種データのテスト利用者。パスキーでサインイン）");

                r.Step("(1) 仮想の認証器を付ける（使えないブラウザでは Skip）");

                try
                {
                    cdp = await context.NewCDPSessionAsync(page);

                    await cdp.SendAsync("WebAuthn.enable", new Dictionary<string, object>() { { "enableUI", false } });
                    JsonElement? added = await cdp.SendAsync("WebAuthn.addVirtualAuthenticator", new Dictionary<string, object>()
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

                    authenticatorId = added.Value.GetProperty("authenticatorId").GetString();
                }
                catch (PlaywrightException e)
                {
                    Skip.If(true, "仮想の認証器を付けられません（" + e.Message.Split('\n')[0].Trim() + "）。");
                }

                try
                {
                    r.Step("(2) パスワードでサインインすると、2FA の設定へ送られる。そこからパスキーを登録する（登録の画面は、2FA を有効にするまでの間も使える）");

                    await WebUi.SignInAsync(page, target, userName, password);
                    await WebUi.GotoAsync(page, target.Url("/Manage/ConsentGrants"));

                    r.Verify("パスワードのセッションは、2FA の設定へ送られる", page.Url.Contains("TwoFactorRequired"),
                        "/Manage/Index?message=TwoFactorRequired", page.Url);

                    await WebUi.GotoAsync(page, target.Url("/Manage/AddWebAuthnData"));
                    await page.FillAsync("#password", password);
                    await page.ClickAsync("#register-button");

                    Assert.True(await PasskeyTwoFactorRequirementTests.WaitUntilLeftAsync(page, "/Manage/AddWebAuthnData", 60),
                        "前提: パスキーを登録できること（" + page.Url + "）");

                    r.Step("(3) サインアウトした状態（Cookie を消す）で、パスキーでサインインし、2FA の設定でない画面を開く");

                    await context.ClearCookiesAsync();
                    await WebUi.GotoAsync(page, target.Url("/Account/Login"));
                    await page.FillAsync("#Email", userName);
                    await page.ClickAsync("#webauthn_signin");

                    Assert.True(await PasskeyTwoFactorRequirementTests.WaitUntilLeftAsync(page, "/Account/Login", 30),
                        "前提: パスキーでサインインできること（" + page.Url + "）");

                    await WebUi.GotoAsync(page, target.Url("/Manage/ConsentGrants"));

                    r.Verify("パスキーのセッションは、2FA の設定へ送られない",
                        page.Url.Contains("/Manage/ConsentGrants") && !page.Url.Contains("TwoFactorRequired"),
                        "/Manage/ConsentGrants", page.Url);

                    r.Step("(4) SecurityStamp の確かめの間隔（" + interval + " 秒）を過ぎてから、もう一度開く");

                    await Task.Delay(TimeSpan.FromSeconds(interval + PasskeyTwoFactorRequirementTests.MarginSeconds));
                    await WebUi.GotoAsync(page, target.Url("/Manage/ConsentGrants"));

                    r.Verify("確かめの後も、パスキーのセッションは 2FA の設定へ送られない（印がチケットに残る）",
                        page.Url.Contains("/Manage/ConsentGrants") && !page.Url.Contains("TwoFactorRequired"),
                        "/Manage/ConsentGrants", page.Url);
                }
                finally
                {
                    //  **登録したパスキーを消す**（種データの利用者に残さない。消せるのは、パスキーのセッションか 2FA を満たしたセッション）。
                    await PasskeyTwoFactorRequirementTests.RemoveRegisteredPasskeyAsync(context, cdp, authenticatorId, target, password);
                }

                r.Done();
            }
        }

        /// <summary>仮想の認証器が作った資格情報を、管理画面から消す</summary>
        /// <param name="context">IBrowserContext（パスキーでサインインしたセッション）</param>
        /// <param name="cdp">ICDPSession</param>
        /// <param name="authenticatorId">仮想の認証器の ID</param>
        /// <param name="target">対象</param>
        /// <param name="password">今のパスワード（出力しないこと）</param>
        /// <returns>Task</returns>
        private static async Task RemoveRegisteredPasskeyAsync(
            IBrowserContext context, ICDPSession cdp, string authenticatorId, TargetInfo target, string password)
        {
            if (cdp == null || authenticatorId == null)
            {
                return;
            }

            try
            {
                JsonElement? listed = await cdp.SendAsync("WebAuthn.getCredentials",
                    new Dictionary<string, object>() { { "authenticatorId", authenticatorId } });

                foreach (JsonElement credential in listed.Value.GetProperty("credentials").EnumerateArray())
                {
                    //  **CDP は base64、MPAS の PublicKeyId は base64url。**
                    string id = credential.GetProperty("credentialId").GetString()
                        .TrimEnd('=').Replace('+', '-').Replace('/', '_');

                    IAPIResponse index = await context.APIRequest.GetAsync(target.Url("/Manage/Index"));
                    string body = await index.TextAsync();

                    IFormData form = context.APIRequest.CreateFormData();
                    form.Set("__RequestVerificationToken", Html.Antiforgery(body));
                    form.Set("publicKeys", id);
                    form.Set("password", password);

                    await context.APIRequest.PostAsync(target.Url("/Manage/RemoveWebAuthnData"),
                        new APIRequestContextOptions() { Form = form });
                }
            }
            catch (PlaywrightException)
            {
                //  **後片付けの失敗で、測った結果を消さない**（mem の通しでは、サイトの起動で消える）。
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
    }
}
