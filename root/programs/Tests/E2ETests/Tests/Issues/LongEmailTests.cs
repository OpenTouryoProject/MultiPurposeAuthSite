//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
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
//* クラス名        ：LongEmailTests
//* クラス日本語名  ：RT-515 列の幅を超えるメアドを、入力の画面で断る（ストアの方言によらない）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#515）
//*  2026/12/10  玄人 幸道         RT-515.3：編集の画面が、検証の失敗でエラーを付けて出し直すようになったので、Email の欄のエラーも見る（#517）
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
    /// <summary>
    /// RT-515. **利用者の行の `Email` の列の幅（256 文字）を超えるメアドは、入力の画面で断る**（メアドの変更・サインアップ・管理者の作成と編集）。
    /// </summary>
    /// <remarks>
    /// **以前は `[EmailAddress]` だけで長さを見ておらず、DB のストアでは書くところで 500 になっていた**
    /// （メアドの変更は、確認のメールまで送り、リンクを踏んだところで 500。#515）。**`mem` は列の幅が無いので通っていた。**
    /// **画面の検証で断るので、ストアの方言によらず同じになる**（`mem` の通しでも、直す前は落ちる）。
    /// </remarks>
    public class LongEmailTests : TargetTestBase
    {
        /// <summary>列の幅</summary>
        private const int MaxLength = 256;

        /// <summary>送っていないことを確かめるまで待つ時間</summary>
        private static readonly TimeSpan NoMailWait = TimeSpan.FromSeconds(5);

        /// <summary>確認のメールを待つ時間</summary>
        private static readonly TimeSpan MailTimeout = TimeSpan.FromSeconds(15);

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public LongEmailTests(ITestOutputHelper output) : base(output) { }

        #region RT-515.1

        /// <summary>RT-515.1 メアドの変更は、257 文字のメアドを断り、256 文字は変えられる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT51501_メアドの変更は列の幅を超えるメアドを断る(string targetKey)
        {
            using (IdPClient admin = await this.AdminClientAsync(targetKey))
            {
                string name = LongEmailTests.UniqueName();
                string email = name + "@example.com";
                string password = admin.Config.Get("TestUserPWD");
                string tooLong = LongEmailTests.EmailOf(name + "_l", LongEmailTests.MaxLength + 1);
                string fits = LongEmailTests.EmailOf(name + "_f", LongEmailTests.MaxLength);

                TestReport r = this.Report("RT-515.1",
                    "**メアドの変更で、257 文字のメアドは入力の画面で断り（確認のメールを送らない）、256 文字のメアドは確認のリンクで変えられる**",
                    "**利用者の行の `Email` の列は 256 文字**（3 方言とも）。**以前は、長さを見ずに確認のメールを送り、DB のストアではリンクを踏んだところで 500 になっていた**（#515）。"
                    + "**列の幅に収まるメアドは、従来どおり変えられる**（境目）。",
                    "#515");

                r.Target("利用者 " + name + " のメアドを、/Manage/ChangeEmail で変える");

                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) 使い捨ての利用者を作り、サインインする");

                    Assert.True(LongEmailTests.IsRedirect(await UsersAdmin.CreateAsync(admin, name, email, "User")),
                        "前提: 利用者を作れること");

                    using (IdPClient user = this.Client(targetKey))
                    {
                        Assert.True(await user.TrySignInAsync(name, password), "前提: 作った利用者でサインインできること");

                        r.Step("(2) 257 文字のメアドを送る");

                        string body = await (await LongEmailTests.PostChangeEmailAsync(user, tooLong, password)).Content.ReadAsStringAsync();

                        r.Verify("入力の画面が出し直され、Email の欄にエラーが出る",
                            Html.HasField(body, "ConfirmEmail") && Html.HasFieldError(body, "Email"),
                            "出し直される（Email の欄にエラー）",
                            !Html.HasField(body, "ConfirmEmail") ? "**確認の画面に移った**" : (Html.HasFieldError(body, "Email") ? "出し直される（Email の欄にエラー）" : "**Email の欄にエラーが無い**"));

                        MailOutbox.Message none = await MailOutbox.WaitForAsync(user.Target, tooLong, "EmailConfirmation", LongEmailTests.NoMailWait);

                        r.Verify("確認のメールを送らない", none == null, "送らない", none == null ? "送らない" : "**送った**");

                        r.Step("(3) 256 文字のメアドを送り、確認のリンクを踏む");

                        body = await (await LongEmailTests.PostChangeEmailAsync(user, fits, password)).Content.ReadAsStringAsync();

                        r.Verify("確認の画面に移る", !Html.HasField(body, "ConfirmEmail"),
                            "移る", Html.HasField(body, "ConfirmEmail") ? "**入力の画面が出し直された**" : "移る");

                        MailOutbox.Message mail = await MailOutbox.WaitForAsync(user.Target, fits, "EmailConfirmation", LongEmailTests.MailTimeout);

                        r.Verify("確認のメールが届く", mail != null, "届く", mail == null ? "**届かない**" : "届いた");
                        Assert.NotNull(mail);

                        HttpResponseMessage confirm = await user.GetAsync(user.ToLocalUrl(MailOutbox.FindUrl(mail, "/Manage/EmailConfirmation")));

                        r.Verify("リンクを踏むと、変更の成功へリダイレクトする",
                            LongEmailTests.IsRedirect(confirm) && (confirm.Headers.Location?.ToString() ?? "").Contains("ChangeEmailSuccess"),
                            "ChangeEmailSuccess へ", (int)confirm.StatusCode + " " + confirm.Headers.Location);

                        string index = await user.GetStringAsync("/Manage/Index");

                        r.Verify("メアドが 256 文字のメアドに変わる", (index ?? "").Contains(fits),
                            "変わる", (index ?? "").Contains(fits) ? "変わる" : "**変わらない**");
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-515.2

        /// <summary>RT-515.2 サインアップは、257 文字のメアドを断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT51502_サインアップは列の幅を超えるメアドを断る(string targetKey)
        {
            using (IdPClient admin = await this.AdminClientAsync(targetKey))
            using (IdPClient client = this.Client(targetKey))
            {
                string name = LongEmailTests.UniqueName();
                string tooLong = LongEmailTests.EmailOf(name, LongEmailTests.MaxLength + 1);
                string password = client.Config.Get("TestUserPWD");

                TestReport r = this.Report("RT-515.2",
                    "**サインアップで、257 文字のメアドは入力の画面で断り、利用者を作らない**",
                    "**利用者の行の `Email` の列は 256 文字。以前は長さを見ておらず、DB のストアでは利用者を作るところで失敗していた**（#515 の横展開）。",
                    "#515");

                r.Target("POST /Account/Register（Email は 257 文字）");

                HttpResponseMessage get = await client.GetAsync("/Account/Register");
                string form = await get.Content.ReadAsStringAsync();

                Skip.IfNot(get.StatusCode == HttpStatusCode.OK && Html.HasField(form, "ConfirmPassword"),
                    "サインアップ画面が開きません（EnableSignupProcess を確認）。");

                try
                {
                    r.Step("(1) 257 文字のメアドでサインアップを送る");

                    HttpResponseMessage post = await client.PostFormAsync("/Account/Register", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(form) },
                        { "Name", name },
                        { "Email", tooLong },
                        { "Password", password },
                        { "ConfirmPassword", password }
                    });

                    string body = await post.Content.ReadAsStringAsync();

                    r.VerifyEqual("HTTP 200（入力の画面）", "200", ((int)post.StatusCode).ToString());

                    r.Verify("入力の画面が出し直され、Email の欄にエラーが出る",
                        Html.HasField(body, "ConfirmPassword") && Html.HasFieldError(body, "Email"),
                        "出し直される（Email の欄にエラー）",
                        !Html.HasField(body, "ConfirmPassword") ? "**入力の画面ではない**" : (Html.HasFieldError(body, "Email") ? "出し直される（Email の欄にエラー）" : "**Email の欄にエラーが無い**"));

                    r.Step("(2) 利用者は作られていない");

                    string id = UsersAdmin.FindId(await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync(), name);

                    r.Verify("利用者の一覧に無い", string.IsNullOrEmpty(id), "無い", string.IsNullOrEmpty(id) ? "無い" : "**在る**");
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-515.3

        /// <summary>RT-515.3 管理者の利用者の作成と編集は、257 文字のメアドを断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT51503_管理者の作成と編集は列の幅を超えるメアドを断る(string targetKey)
        {
            using (IdPClient admin = await this.AdminClientAsync(targetKey))
            {
                string name = LongEmailTests.UniqueName();
                string other = LongEmailTests.UniqueName();
                string email = name + "@example.com";
                string tooLong = LongEmailTests.EmailOf(name, LongEmailTests.MaxLength + 1);

                TestReport r = this.Report("RT-515.3",
                    "**管理者の利用者の作成と編集で、257 文字のメアドは検証で断り、利用者を作らない・メアドを変えない**",
                    "**利用者の行の `Email` の列は 256 文字。以前は長さを見ておらず、DB のストアでは書くところで失敗していた**（#515 の横展開）。"
                    + "**編集の画面は、#517 で、検証に失敗したらリダイレクトせずにエラーを付けて出し直すようになった**（以前はエラーを出さずに編集の画面へリダイレクトしていた）。",
                    "#515");

                r.Target("POST /UsersAdmin/Create・/UsersAdmin/Edit（Email は 257 文字）");

                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) 257 文字のメアドで利用者を作る");

                    HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, other, LongEmailTests.EmailOf(other, LongEmailTests.MaxLength + 1), "User");
                    string createdBody = await created.Content.ReadAsStringAsync();

                    r.Verify("作成の画面が出し直され、Email の欄にエラーが出る",
                        !LongEmailTests.IsRedirect(created) && Html.HasFieldError(createdBody, "Email"),
                        "出し直される（Email の欄にエラー）",
                        LongEmailTests.IsRedirect(created) ? "**作成した（リダイレクト）**" : (Html.HasFieldError(createdBody, "Email") ? "出し直される（Email の欄にエラー）" : "**Email の欄にエラーが無い**（HTTP " + (int)created.StatusCode + "）"));

                    string list = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();

                    r.Verify("利用者は作られていない", string.IsNullOrEmpty(UsersAdmin.FindId(list, other)),
                        "作られていない", string.IsNullOrEmpty(UsersAdmin.FindId(list, other)) ? "作られていない" : "**作られた**");

                    r.Step("(2) 利用者を作り、メアドを 257 文字に編集する");

                    Assert.True(LongEmailTests.IsRedirect(await UsersAdmin.CreateAsync(admin, name, email, "User")), "前提: 利用者を作れること");

                    string id = UsersAdmin.FindId(await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync(), name);
                    Assert.False(string.IsNullOrEmpty(id), "前提: 作った利用者の id を引けること");

                    HttpResponseMessage edited = await UsersAdmin.EditAsync(admin, id, name, tooLong, "User");

                    //  **編集の画面は、検証に失敗すると、エラーを付けて出し直す**（#517。以前はエラーを出さずにリダイレクトしていた）。
                    string location = edited.Headers.Location?.ToString() ?? "";
                    string editedBody = await edited.Content.ReadAsStringAsync();

                    r.Verify("更新の成功（一覧へ EditSuccess）にならない",
                        !location.Contains("EditSuccess"),
                        "ならない", location.Contains("EditSuccess") ? "**なった**（" + location + "）" : "ならない（HTTP " + (int)edited.StatusCode + " " + location + "）");

                    r.Verify("編集の画面が出し直され、Email の欄にエラーが出る",
                        !LongEmailTests.IsRedirect(edited) && Html.HasFieldError(editedBody, "Email"),
                        "出し直される（Email の欄にエラー）",
                        LongEmailTests.IsRedirect(edited) ? "**リダイレクトした**（" + location + "）" : (Html.HasFieldError(editedBody, "Email") ? "出し直される（Email の欄にエラー）" : "**Email の欄にエラーが無い**（HTTP " + (int)edited.StatusCode + "）"));

                    string after = UsersAdmin.FindEmail(await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync(), name);

                    r.VerifyEqual("メアドは元のまま", email, after ?? "（無し）");
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                    await UsersAdmin.DeleteByUserNameAsync(admin, other);
                }

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>管理者でサインインした IdPClient</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>IdPClient</returns>
        private async Task<IdPClient> AdminClientAsync(string targetKey)
        {
            IdPClient client = this.Client(targetKey);
            await client.SignInAsAdministratorAsync();

            return client;
        }

        /// <summary>メアドの変更を送る（AntiForgeryToken は画面から取る）</summary>
        /// <param name="user">IdPClient</param>
        /// <param name="newEmail">新しいメアド</param>
        /// <param name="password">パスワード</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostChangeEmailAsync(IdPClient user, string newEmail, string password)
        {
            string html = await user.GetStringAsync("/Manage/ChangeEmail");

            Assert.False(string.IsNullOrEmpty(html), "前提: /Manage/ChangeEmail が開くこと");

            return await user.PostFormAsync("/Manage/ChangeEmail", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(html) },
                { "Email", newEmail },
                { "ConfirmEmail", newEmail },
                { "Password", password }
            });
        }

        /// <summary>指定の長さのメアドを作る（`<接頭辞>xxx…@example.com`）</summary>
        /// <param name="prefix">接頭辞（一意にする）</param>
        /// <param name="length">長さ</param>
        /// <returns>メアド</returns>
        private static string EmailOf(string prefix, int length)
        {
            const string domain = "@example.com";

            return prefix + new string('x', length - prefix.Length - domain.Length) + domain;
        }

        /// <summary>リダイレクトか</summary>
        /// <param name="res">応答</param>
        /// <returns>リダイレクトなら true</returns>
        private static bool IsRedirect(HttpResponseMessage res)
        {
            return res.StatusCode == HttpStatusCode.Found
                || res.StatusCode == HttpStatusCode.Redirect
                || res.StatusCode == HttpStatusCode.SeeOther;
        }

        /// <summary>この回だけの利用者名を作る（DB ストアでも衝突しない）</summary>
        /// <returns>利用者名</returns>
        private static string UniqueName()
        {
            return "e2e_mail_" + Guid.NewGuid().ToString("N").Substring(0, 8);
        }

        #endregion
    }
}
