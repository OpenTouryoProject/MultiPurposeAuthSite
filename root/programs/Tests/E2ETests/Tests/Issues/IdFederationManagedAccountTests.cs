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
//* クラス名        ：IdFederationManagedAccountTests
//* クラス日本語名  ：RT-641.1〜.3 ID 連携の上流で管理する利用者に、下流でアカウントを作る・変える操作をさせない（両版のサイト）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#641）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Container;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-641.1〜.3 **上流の登録の `email_domains` に入るドメインの利用者は、上流で管理する**（#641）。
    /// </summary>
    /// <remarks>
    /// **#639 は、そのドメインの利用者に、ID 連携を伴わないサインインとメアドの変更をさせないようにした。**
    /// **#641 は、下流でアカウントを作る・変える操作もさせない**（下流に資格情報を作らせない）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | `RT-641.1` | そのドメインのメアドでは、サインアップできず、理由が出る（利用者を作らない） |
    /// | `RT-641.2` | そのドメインの利用者には、パスワードの失念でメールを送らない（画面は同じ）。メアドをそのドメインへ変える前に送ったリセットのリンクでも、パスワードを決めさせない |
    /// | `RT-641.3` | そのドメインの利用者は、管理画面で、パスワードの設定・変更、利用者名の変更、パスキーの登録（net10.0 版）、外部ログインの追加、アカウントの削除を断られる。同意の一覧・セッションの一覧・2FA の電話の画面は使える。対照に、ほかのドメインの利用者はパスワードを変える画面を開ける |
    ///
    /// **両版のサイトは、単数キーの上流に `IdFederationEmailDomains=e2e639.example` を持つ**（`test.ps1`。#639 と同じテスト専用のドメイン）。
    /// </remarks>
    public class IdFederationManagedAccountTests : TargetTestBase
    {
        /// <summary>メールの届くのを待つ長さ</summary>
        private static readonly TimeSpan MailTimeout = TimeSpan.FromSeconds(30);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationManagedAccountTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-641.1 そのドメインのメアドでは、サインアップできない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64101_ID連携の上流で管理するドメインのメアドではサインアップできない(string targetKey)
        {
            IdFederationOnlyDomainTests.SkipIfNotConfigured();

            TestReport r = this.Report("RT-641.1",
                "ID 連携の上流で管理するドメインのメアドでは、サインアップできず、理由が出る",
                "**そのドメインの利用者は、上流で管理する**（#641）。**以前は、サインアップで、そのドメインの利用者を下流に作れた**"
                + "（パスワードを持つ利用者になる。サインインは #639 で断るが、上流の管理の外の利用者が残る）。"
                + "**ドメインで決める**ので、利用者が居るかどうかは、この断りから分からない。",
                "設計：AccountLink.MayManageAccountWithoutIdFederation の remarks / #641");

            string userName = "e2e641s" + Guid.NewGuid().ToString("N").Substring(0, 8);
            string email = userName + "@" + IdFederationOnlyDomainTests.Domain;

            r.Target("POST /Account/Register（" + TestEnv.Target(targetKey).DisplayName + "。" + email + "）");

            try
            {
                using (IdPClient client = this.Client(targetKey))
                {
                    r.Step("(1) そのドメインのメアドでサインアップする");

                    HttpResponseMessage get = await client.GetAsync("/Account/Register");
                    string formBody = await get.Content.ReadAsStringAsync();

                    Skip.IfNot(get.StatusCode == HttpStatusCode.OK && Html.HasField(formBody, "ConfirmPassword"),
                        "サインアップ画面が開きません（EnableSignupProcess を確認）。");

                    string password = client.Config.Get("TestUserPWD");

                    HttpResponseMessage post = await client.PostFormAsync("/Account/Register", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(formBody) },
                        { "Name", userName },
                        { "Email", email },
                        { "Password", password },
                        { "ConfirmPassword", password }
                    });

                    string body = await post.Content.ReadAsStringAsync();

                    r.Verify("理由を出す", IdFederationManagedAccountTests.ShowsSignupRefusal(body),
                        "SignupOnlyByIdFederation の文面", IdFederationManagedAccountTests.ShowsSignupRefusal(body) ? "出た" : "**出ない**");
                }

                r.Step("(2) 下流に、その利用者が作られていない");

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();

                    string index = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();

                    r.Verify("利用者を作らない", UsersAdmin.FindId(index, userName) == null,
                        "無い", UsersAdmin.FindId(index, userName) == null ? "無い" : "**在る**");
                }
            }
            finally
            {
                await IdFederationManagedAccountTests.DeleteLocalUserAsync(this, targetKey, userName);
            }

            r.Done();
        }

        /// <summary>RT-641.2 そのドメインの利用者には、パスワードの失念でメールを送らず、前に送ったリンクでもパスワードを決めさせない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64102_ID連携の上流で管理する利用者にはパスワードの失念とリセットをさせない(string targetKey)
        {
            IdFederationOnlyDomainTests.SkipIfNotConfigured();
            MailOutbox.SkipIfUnavailable(TestEnv.Target(targetKey));

            TestReport r = this.Report("RT-641.2",
                "ID 連携の上流で管理する利用者には、パスワードの失念でリセットのメールを送らず（画面は同じ）、前に送ったリセットのリンクでもパスワードを決めさせない",
                "**そのドメインの利用者に、下流のパスワードを作らせない**（#641）。**以前は、パスワードの失念でパスワードを決められた**（#640 で取り込んだ利用者も）。"
                + "**画面は送ったときと同じ**（#294。居るかどうかを明かさない）。**リセットの口は、code を確かめてから断る。**",
                "設計：AccountLink.MayManageAccountWithoutIdFederation の remarks / #641");

            await using (ThrowawayUser domainUser = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6412d_", IdFederationOnlyDomainTests.Domain))
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6412_"))
            {
                string password = TestEnv.Target(targetKey).Config.Get("TestUserPWD");
                string newPassword = password + "64102";

                r.Target("POST /Account/ForgotPassword・GET / POST /Account/ResetPassword（" + TestEnv.Target(targetKey).DisplayName + "）");

                using (IdPClient client = this.Client(targetKey))
                {
                    r.Step("(1) そのドメインの利用者のメアドで、パスワードの失念を送る");

                    HttpResponseMessage forgot = await IdFederationManagedAccountTests.PostForgotPasswordAsync(client, domainUser.Email);
                    string forgotBody = await forgot.Content.ReadAsStringAsync();

                    r.Verify("画面は、送ったときと同じ（入力欄が無い）", forgot.StatusCode == HttpStatusCode.OK && !Html.HasField(forgotBody, "Email"),
                        "確認の画面", Html.Describe(forgotBody));

                    r.Step("(2) 対照：ほかのドメインの利用者のメアドで、パスワードの失念を送る（リセットのメールが届く）");

                    await IdFederationManagedAccountTests.PostForgotPasswordAsync(client, user.Email);

                    MailOutbox.Message mail = await MailOutbox.WaitForAsync(client.Target, user.Email, "ResetPassword", MailTimeout);

                    r.Verify("対照：ほかのドメインの利用者には、リセットのメールが届く", mail != null,
                        "届く", mail == null ? "**届かない**" : "届いた");

                    r.Verify("そのドメインの利用者には、リセットのメールを送らない（対照が届くまで待った）",
                        MailOutbox.Count(client.Target, domainUser.Email, "ResetPassword") == 0,
                        "0 通", MailOutbox.Count(client.Target, domainUser.Email, "ResetPassword") + " 通");

                    Assert.True(mail != null, "前提: リセットのメールが届くこと");

                    string link = MailOutbox.FindUrl(mail, "/Account/ResetPassword");
                    Assert.False(string.IsNullOrEmpty(link), "前提: 本文にリセットのリンクが在ること");

                    r.Step("(3) 管理画面で、その利用者のメアドをそのドメインへ変える（リンクを送った後に、上流で管理するようにした場合）");

                    string domainEmail = user.UserName + "@" + IdFederationOnlyDomainTests.Domain;

                    using (IdPClient admin = this.Client(targetKey))
                    {
                        await admin.SignInAsAdministratorAsync();

                        string index = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();
                        string id = UsersAdmin.FindId(index, user.UserName);

                        HttpResponseMessage edited = await UsersAdmin.EditAsync(admin, id, user.UserName, domainEmail, null);

                        Assert.True(edited.StatusCode == HttpStatusCode.Found || edited.StatusCode == HttpStatusCode.Redirect,
                            "前提: 管理画面でメアドを変えられること（HTTP " + (int)edited.StatusCode + "）");
                    }

                    r.Step("(4) 前に届いたリンクを踏み、新しいパスワードを送る");

                    string page = await (await client.GetAsync(client.ToLocalUrl(link))).Content.ReadAsStringAsync();

                    r.Verify("リンクの画面で理由を出す", IdFederationManagedAccountTests.ShowsResetRefusal(page),
                        "ResetPasswordOnlyByIdFederation の文面", IdFederationManagedAccountTests.ShowsResetRefusal(page) ? "出た" : "**出ない**（" + Html.Describe(page) + "）");

                    Dictionary<string, string> form = Html.HiddenInputs(page);
                    form["Email"] = domainEmail;
                    form["Password"] = newPassword;
                    form["ConfirmPassword"] = newPassword;

                    HttpResponseMessage reset = await client.PostFormAsync("/Account/ResetPassword", form);
                    string resetBody = await reset.Content.ReadAsStringAsync();

                    r.Verify("送っても、理由を出してパスワードを決めさせない", IdFederationManagedAccountTests.ShowsResetRefusal(resetBody),
                        "ResetPasswordOnlyByIdFederation の文面", IdFederationManagedAccountTests.ShowsResetRefusal(resetBody) ? "出た" : "**出ない**（" + Html.Describe(resetBody) + "）");
                }

                r.Step("(5) パスワードは変わっていない（管理画面でメアドを戻し、元のパスワードでサインインできる）");

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();

                    string index = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();
                    await UsersAdmin.EditAsync(admin, UsersAdmin.FindId(index, user.UserName), user.UserName, user.Email, null);
                }

                using (IdPClient withNew = user.Client())
                {
                    bool signedIn = await withNew.TrySignInAsync(user.UserName, newPassword);
                    r.Verify("新しいパスワードでは入れない", !signedIn, "入れない", signedIn ? "**入れた**" : "入れなかった");
                }
            }

            r.Done();
        }

        /// <summary>RT-641.3 そのドメインの利用者は、管理画面で、アカウントを変える操作を断られる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64103_ID連携の上流で管理する利用者は管理画面でアカウントを変えられない(string targetKey)
        {
            IdFederationOnlyDomainTests.SkipIfNotConfigured();

            string upstream;

            using (IdPClient probe = this.Client(targetKey))
            {
                upstream = await IdFederation.SkipIfUpstreamIsDownAsync(probe);
            }

            TestReport r = this.Report("RT-641.3",
                "ID 連携の上流で管理する利用者は、管理画面で、パスワードの設定・変更、利用者名の変更、パスキーの登録、外部ログインの追加、アカウントの削除を断られる",
                "**そのドメインの利用者に、下流で資格情報を作らせず、アカウントを変えさせない**（#641）。**以前は、ID 連携でサインインした後に、管理画面でパスワードを決められた。**"
                + "**同意の取り消し・セッションの終わり・個人データの参照・2FA の有効化は、今のまま使える**（2FA は単独でサインインに使えない。人の判断）。",
                "設計：AccountLink.MayManageAccountWithoutIdFederation の remarks / #641");

            string upstreamUser = "e2e641u" + Guid.NewGuid().ToString("N").Substring(0, 8);

            //  **パスワードを持つ、そのドメインの利用者を、下流の管理画面で先に作る**（設定を足す前にパスワードを決めた利用者・#640 で取り込んだ利用者に当たる）。
            await using (ThrowawayUser local = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6413d_", IdFederationOnlyDomainTests.Domain))
            await using (ThrowawayUser other = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6413_"))
            try
            {
                r.Target(TestEnv.Target(targetKey).DisplayName + " の /Manage/*（上流 " + upstream + " から ID 連携でサインインした " + local.Email + "）");

                r.Step("(0) 上流に同じメアドの利用者を作り、ID 連携でサインインする（下流の利用者にメアドで結び付く）");

                await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.UpstreamKey, upstreamUser, local.Email);

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await IdFederationProvisioningTests.SignInUpstreamAsync(client, upstream, upstreamUser),
                        "前提: 上流に " + upstreamUser + " でサインインできること");

                    FederationResult fed = await IdFederation.FederateAsync(client, "");

                    Assert.True(fed.Authorized && await Saml2Federation.IsSignedInAsync(client),
                        "前提: ID 連携でサインインできること");

                    string token = Html.Antiforgery(await client.GetStringAsync("/Manage/Index"));

                    r.Step("(1) アカウントを変える画面を開く・送る（どれも、管理画面の先頭へ理由を付けて戻す）");

                    List<KeyValuePair<string, HttpResponseMessage>> refused = new List<KeyValuePair<string, HttpResponseMessage>>()
                    {
                        new KeyValuePair<string, HttpResponseMessage>("GET /Manage/SetPassword", await client.GetAsync("/Manage/SetPassword")),
                        new KeyValuePair<string, HttpResponseMessage>("POST /Manage/SetPassword", await client.PostFormAsync("/Manage/SetPassword",
                            IdFederationManagedAccountTests.Form(token, new Dictionary<string, string>()
                            {
                                { "NewPassword", client.Config.Get("TestUserPWD") + "64103" },
                                { "ConfirmPassword", client.Config.Get("TestUserPWD") + "64103" }
                            }))),
                        new KeyValuePair<string, HttpResponseMessage>("GET /Manage/ChangePassword", await client.GetAsync("/Manage/ChangePassword")),
                        new KeyValuePair<string, HttpResponseMessage>("POST /Manage/ChangePassword", await client.PostFormAsync("/Manage/ChangePassword",
                            IdFederationManagedAccountTests.Form(token, new Dictionary<string, string>()
                            {
                                { "OldPassword", client.Config.Get("TestUserPWD") },
                                { "NewPassword", client.Config.Get("TestUserPWD") + "64103" },
                                { "ConfirmPassword", client.Config.Get("TestUserPWD") + "64103" }
                            }))),
                        new KeyValuePair<string, HttpResponseMessage>("GET /Manage/ChangeUserName", await client.GetAsync("/Manage/ChangeUserName")),
                        new KeyValuePair<string, HttpResponseMessage>("POST /Manage/ChangeUserName", await client.PostFormAsync("/Manage/ChangeUserName",
                            IdFederationManagedAccountTests.Form(token, new Dictionary<string, string>()
                            {
                                { "UserNameForEdit", "renamed641" + Guid.NewGuid().ToString("N").Substring(0, 8) },
                                { "Password", client.Config.Get("TestUserPWD") }
                            }))),
                        new KeyValuePair<string, HttpResponseMessage>("POST /Manage/ExternalLogin", await client.PostFormAsync("/Manage/ExternalLogin",
                            IdFederationManagedAccountTests.Form(token, new Dictionary<string, string>() { { "provider", "Google" } }))),
                        new KeyValuePair<string, HttpResponseMessage>("POST /Manage/DeleteGdprPersonalData", await client.PostFormAsync("/Manage/DeleteGdprPersonalData",
                            IdFederationManagedAccountTests.Form(token, new Dictionary<string, string>() { { "Password", client.Config.Get("TestUserPWD") } }))),
                    };

                    if (targetKey == "core")
                    {
                        //  **パスキーのサインインは net10.0 版だけ**（#137）。
                        refused.Add(new KeyValuePair<string, HttpResponseMessage>("GET /Manage/AddWebAuthnData", await client.GetAsync("/Manage/AddWebAuthnData")));
                        refused.Add(new KeyValuePair<string, HttpResponseMessage>("POST /Manage/AddWebAuthnData", await client.PostFormAsync("/Manage/AddWebAuthnData",
                            IdFederationManagedAccountTests.Form(token, new Dictionary<string, string>()
                            {
                                { "fido2Data", "{}" },
                                { "sequenceNo", "1" },
                                { "password", client.Config.Get("TestUserPWD") }
                            }))));
                    }

                    foreach (KeyValuePair<string, HttpResponseMessage> item in refused)
                    {
                        string location = item.Value.Headers.Location?.ToString() ?? "";

                        r.Verify(item.Key + " は、理由を付けて管理画面の先頭へ戻す",
                            location.Contains("AccountChangeOnlyByIdFederation"),
                            "/Manage/Index?Message=AccountChangeOnlyByIdFederation", "HTTP " + (int)item.Value.StatusCode + " " + location);
                    }

                    r.Step("(2) 管理画面の先頭に、理由が出る");

                    string indexBody = await client.GetStringAsync("/Manage/Index?Message=AccountChangeOnlyByIdFederation");

                    r.Verify("理由を出す", IdFederationManagedAccountTests.ShowsManageRefusal(indexBody),
                        "AccountChangeOnlyByIdFederation の文面", IdFederationManagedAccountTests.ShowsManageRefusal(indexBody) ? "出た" : "**出ない**");

                    r.Step("(3) 同意の一覧・セッションの一覧・2FA の電話の画面は、今のまま開ける");

                    foreach (string path in new[] { "/Manage/ConsentGrants", "/Manage/Sessions", "/Manage/AddPhoneNumber" })
                    {
                        HttpResponseMessage page = await client.GetAsync(path);
                        string location = page.Headers.Location?.ToString() ?? "";

                        r.Verify("GET " + path + " は断らない", !location.Contains("AccountChangeOnlyByIdFederation"),
                            "断らない", "HTTP " + (int)page.StatusCode + " " + location);
                    }
                }

                r.Step("(4) アカウントの削除を断ったので、利用者は残っている");

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();

                    string index = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();

                    r.Verify("利用者は残る", UsersAdmin.FindId(index, local.UserName) != null,
                        "在る", UsersAdmin.FindId(index, local.UserName) != null ? "在る" : "**無い**");
                }

                r.Step("(5) 対照：ほかのドメインの利用者は、パスワードを変える画面を開ける");

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await client.TrySignInAsync(other.UserName, client.Config.Get("TestUserPWD")), "前提: 作った利用者でサインインできること");

                    HttpResponseMessage page = await client.GetAsync("/Manage/ChangePassword");

                    r.Verify("ほかのドメインの利用者は、パスワードを変える画面を開ける", page.StatusCode == HttpStatusCode.OK,
                        "HTTP 200", "HTTP " + (int)page.StatusCode + " " + page.Headers.Location);
                }
            }
            finally
            {
                await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.UpstreamKey, upstreamUser);
            }

            r.Done();
        }

        #region 部品

        /// <summary>偽造防止のトークンを付けたフォーム</summary>
        /// <param name="token">偽造防止のトークン</param>
        /// <param name="fields">項目</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> Form(string token, Dictionary<string, string> fields)
        {
            Dictionary<string, string> form = new Dictionary<string, string>(fields) { { "__RequestVerificationToken", token } };
            return form;
        }

        /// <summary>パスワードの失念を送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="email">メアド</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostForgotPasswordAsync(IdPClient client, string email)
        {
            string html = await client.GetStringAsync("/Account/ForgotPassword");

            return await client.PostFormAsync("/Account/ForgotPassword", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(html) },
                { "Email", email }
            });
        }

        /// <summary>サインアップを断った理由の画面か（英語・日本語のどちらか）</summary>
        /// <param name="body">画面</param>
        /// <returns>そうなら true</returns>
        private static bool ShowsSignupRefusal(string body)
        {
            string text = WebUtility.HtmlDecode(body ?? "");

            return text.Contains("Accounts with this e-mail domain cannot be created here")
                || text.Contains("このドメインのメール アドレスのアカウントは、ここでは作れません");
        }

        /// <summary>リセットを断った理由の画面か（英語・日本語のどちらか）</summary>
        /// <param name="body">画面</param>
        /// <returns>そうなら true</returns>
        private static bool ShowsResetRefusal(string body)
        {
            string text = WebUtility.HtmlDecode(body ?? "");

            return text.Contains("The password of this account cannot be set here")
                || text.Contains("このアカウントのパスワードは、ここでは決められません");
        }

        /// <summary>管理画面で断った理由の画面か（英語・日本語のどちらか）</summary>
        /// <param name="body">画面</param>
        /// <returns>そうなら true</returns>
        private static bool ShowsManageRefusal(string body)
        {
            string text = WebUtility.HtmlDecode(body ?? "");

            return text.Contains("This account is managed by the identity provider of your organization")
                || text.Contains("このアカウントは、組織の ID プロバイダ（ID 連携の上流）で管理しているため");
        }

        /// <summary>サイトの管理画面で利用者を消す（後片付け。消せなくても例外にしない）</summary>
        /// <param name="test">テスト</param>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="userName">利用者名</param>
        /// <returns>Task</returns>
        private static async Task DeleteLocalUserAsync(IdFederationManagedAccountTests test, string targetKey, string userName)
        {
            try
            {
                using (IdPClient admin = test.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    await UsersAdmin.DeleteByUserNameAsync(admin, userName);
                }
            }
            catch (Exception)
            {
                // **後片付けの失敗で、テストの結果を変えない**（名前は毎回違う）。
            }
        }

        #endregion
    }
}
