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
//* クラス名        ：MailLinkHostTests
//* クラス日本語名  ：メールのリンクのホストを、要求の Host から決めない（#624）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/29  玄人 幸道         新規（#624）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>メールのリンクのホストを、要求の Host から決めない E2E テスト（#624）</summary>
    /// <remarks>
    /// **以前は、メールのリンクを要求の `Host` から作っていた**ので、`Host` を偽った「パスワードの失念」の要求で、
    /// **本人に届くリセットのリンクが、偽ったホストを指した**（Host header poisoning。Keycloak の GHSA-959q-32g8-vvp7 の型。#597 で見つけた）。
    /// **リンクは、設定のサイトの URL（`OAuth2AuthorizationServerEndpointsRootURI`）から作る**（`MailLink`。単体テストは `MailLinkTests`）。
    ///
    /// **net48 版（IIS Express）は、バインドに無いホスト名の要求を 400 で断る**ので、偽った `Host` ではサイトまで届かない。
    /// **そのときは断ったことを観測に残し、ふつうの要求で、リンクが設定のサイトの URL を指すことを測る**。
    ///
    /// | ID | メール | 偽った Host を送る口 |
    /// |---|---|---|
    /// | **`RT-624.1`** | パスワードのリセット | `POST /Account/ForgotPassword` |
    /// | **`RT-624.2`** | メアドの確認（登録） | `POST /Account/Register` |
    /// | **`RT-624.3`** | メアドの変更の確認 | `POST /Manage/ChangeEmail` |
    /// </remarks>
    public class MailLinkHostTests : TargetTestBase
    {
        /// <summary>偽るホスト</summary>
        private const string EvilHost = "evil624.example";

        /// <summary>メールを待つ長さ</summary>
        private static readonly TimeSpan MailTimeout = TimeSpan.FromSeconds(30);

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public MailLinkHostTests(ITestOutputHelper output) : base(output) { }

        #region RT-624.1

        /// <summary>RT-624.1 パスワードのリセットのメールのリンクは、要求の Host を偽っても、設定のサイトの URL を指す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62401_リセットのメールのリンクは要求のHostによらない(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e6241_"))
            using (IdPClient client = user.Client())
            {
                MailOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-624.1",
                    "パスワードのリセットのメールのリンクは、要求の Host を偽っても、設定のサイトの URL（OAuth2AuthorizationServerEndpointsRootURI）を指す",
                    "**以前は、偽った `Host` の「パスワードの失念」の要求で、本人に届くリセットのリンク（`code` 付き）が、偽ったホストを指した**（#624）。",
                    "#624");

                r.Target("POST /Account/ForgotPassword（Host: " + MailLinkHostTests.EvilHost + "。使い捨ての利用者 " + user.UserName + "）");

                string html = await client.GetStringAsync("/Account/ForgotPassword");
                Dictionary<string, string> form = new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", Html.Antiforgery(html) },
                    { "Email", user.Email }
                };

                await MailLinkHostTests.SendAsync(r, client, "/Account/ForgotPassword", form);

                MailOutbox.Message mail = await MailOutbox.WaitForAsync(client.Target, user.Email, "ResetPassword", MailLinkHostTests.MailTimeout);
                Assert.True(mail != null, "前提: リセットのメールが届くこと");

                MailLinkHostTests.VerifyLink(r, client, MailOutbox.FindUrl(mail, "/Account/ResetPassword"), "/Account/ResetPassword");

                r.Done();
            }
        }

        #endregion

        #region RT-624.2

        /// <summary>RT-624.2 メアドの確認（登録）のメールのリンクは、要求の Host を偽っても、設定のサイトの URL を指す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62402_登録の確認のメールのリンクは要求のHostによらない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                MailOutbox.SkipIfUnavailable(client.Target);

                string userName = "e2e6242_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string email = userName + "@example.com";
                string password = client.Config.Get("TestUserPWD");

                TestReport r = this.Report("RT-624.2",
                    "メアドの確認（登録）のメールのリンクは、要求の Host を偽っても、設定のサイトの URL（OAuth2AuthorizationServerEndpointsRootURI）を指す",
                    "**リセットと同じ作り方で、登録の確認のリンクも、要求の `Host` から作っていた**（#624）。",
                    "#624");

                r.Target("POST /Account/Register（Host: " + MailLinkHostTests.EvilHost + "。利用者名 = " + userName + "）");

                HttpResponseMessage get = await client.GetAsync("/Account/Register");
                string html = await get.Content.ReadAsStringAsync();

                Skip.IfNot(get.StatusCode == HttpStatusCode.OK && Html.HasField(html, "ConfirmPassword"),
                    "サインアップ画面が開きません（EnableSignupProcess を確認）。");

                Dictionary<string, string> form = new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", Html.Antiforgery(html) },
                    { "Name", userName },
                    { "Email", email },
                    { "Password", password },
                    { "ConfirmPassword", password }
                };

                try
                {
                    await MailLinkHostTests.SendAsync(r, client, "/Account/Register", form);

                    MailOutbox.Message mail = await MailOutbox.WaitForAsync(client.Target, email, "EmailConfirmation", MailLinkHostTests.MailTimeout);
                    Assert.True(mail != null, "前提: 確認のメールが届くこと");

                    MailLinkHostTests.VerifyLink(r, client, MailOutbox.FindUrl(mail, "/Account/EmailConfirmation"), "/Account/EmailConfirmation");
                }
                finally
                {
                    using (IdPClient admin = this.Client(targetKey))
                    {
                        await admin.SignInAsAdministratorAsync();
                        await UsersAdmin.DeleteByUserNameAsync(admin, userName);
                    }
                }

                r.Done();
            }
        }

        #endregion

        #region RT-624.3

        /// <summary>RT-624.3 メアドの変更の確認のメールのリンクは、要求の Host を偽っても、設定のサイトの URL を指す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62403_メアドの変更の確認のメールのリンクは要求のHostによらない(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e6243_"))
            using (IdPClient client = user.Client())
            {
                MailOutbox.SkipIfUnavailable(client.Target);

                string newEmail = "e2e6243_" + Guid.NewGuid().ToString("N").Substring(0, 8) + "@example.com";

                TestReport r = this.Report("RT-624.3",
                    "メアドの変更の確認のメールのリンクは、要求の Host を偽っても、設定のサイトの URL（OAuth2AuthorizationServerEndpointsRootURI）を指す",
                    "**リセットと同じ作り方で、メアドの変更の確認のリンクも、要求の `Host` から作っていた**（#624）。"
                    + "**サインインした利用者の口**なので、偽った `Host` は利用者自身の要求になるが、作り方を揃えたことを測る。",
                    "#624");

                r.Target("POST /Manage/ChangeEmail（Host: " + MailLinkHostTests.EvilHost + "。使い捨ての利用者 " + user.UserName + "）");

                await client.SignInAsync();

                string html = await client.GetStringAsync("/Manage/ChangeEmail");
                Assert.False(string.IsNullOrEmpty(html), "前提: /Manage/ChangeEmail が開くこと");

                Dictionary<string, string> form = new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", Html.Antiforgery(html) },
                    { "Email", newEmail },
                    { "ConfirmEmail", newEmail },
                    { "Password", client.Config.Get("TestUserPWD") }
                };

                await MailLinkHostTests.SendAsync(r, client, "/Manage/ChangeEmail", form);

                MailOutbox.Message mail = await MailOutbox.WaitForAsync(client.Target, newEmail, "EmailConfirmation", MailLinkHostTests.MailTimeout);
                Assert.True(mail != null, "前提: 確認のメールが新しいメアドに届くこと");

                MailLinkHostTests.VerifyLink(r, client, MailOutbox.FindUrl(mail, "/Manage/EmailConfirmation"), "/Manage/EmailConfirmation");

                r.Done();
            }
        }

        #endregion

        #region 中継

        /// <summary>偽った Host でフォームを送る（前段が断ったら、ふつうの要求で送り直す）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="path">パス</param>
        /// <param name="form">フォーム</param>
        /// <returns>Task</returns>
        private static async Task SendAsync(TestReport r, IdPClient client, string path, Dictionary<string, string> form)
        {
            r.Step("(1) Host: " + MailLinkHostTests.EvilHost + " を付けて送る");

            HttpResponseMessage spoofed = await client.SendRawAsync(HttpMethod.Post, path,
                new FormUrlEncodedContent(form), null,
                new Dictionary<string, string>() { { "Host", MailLinkHostTests.EvilHost } });

            if (spoofed.StatusCode == HttpStatusCode.BadRequest)
            {
                //  **前段（IIS Express のバインド）が、知らないホスト名を断った**（サイトまで届かない。net48 版）
                r.Observe("偽った Host の要求", "HTTP 400（前段が、バインドに無いホスト名を断った。サイトまで届かない）");

                r.Step("(1') ふつうの要求で送り直す（リンクの作り方を測る）");

                HttpResponseMessage plain = await client.PostFormAsync(path, form);
                Assert.True((int)plain.StatusCode < 400, "前提: ふつうの要求が通ること（HTTP " + (int)plain.StatusCode + "）");
            }
            else
            {
                r.Observe("偽った Host の要求", "HTTP " + (int)spoofed.StatusCode + "（サイトまで届いた）");
            }

            r.Step("(2) 届いたメールのリンクを読む");
        }

        /// <summary>リンクが、設定のサイトの URL を指すことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="link">メールのリンク</param>
        /// <param name="path">リンクのパス</param>
        private static void VerifyLink(TestReport r, IdPClient client, string link, string path)
        {
            string expected = client.Target.BaseUrl + path + "?";

            //  **リンクのクエリには、トークン（`code`）が在る**ので、報告にはパスまでを出す
            string shown = (link == null) ? "**リンクが無い**" : link.Split('?')[0];

            r.Verify("リンクは、設定のサイトの URL を指す",
                link != null && link.StartsWith(expected, StringComparison.OrdinalIgnoreCase),
                expected + "…", shown);
            r.Verify("リンクは、偽ったホストを指さない",
                link != null && link.IndexOf(MailLinkHostTests.EvilHost, StringComparison.OrdinalIgnoreCase) < 0,
                "指さない", shown);
        }

        #endregion
    }
}
