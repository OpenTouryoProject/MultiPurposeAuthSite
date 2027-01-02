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
//* クラス名        ：UserNameControlCharacterTests
//* クラス日本語名  ：RT-657 制御文字を含む利用者名を断り、操作ログに偽の行を入れさせない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/02  玄人 幸道         新規（#657）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-657 制御文字を含む利用者名（サインアップ・利用者名の変更・管理者の作成）。
    /// </summary>
    /// <remarks>
    /// **以前は、改行を含む利用者名を作れ、その名前を書く操作ログの行が分かれて、偽の行を足せた**（ログの偽造。CWE-117。#657）。
    /// 入れる名前は「この回だけの前半 + CR LF + 偽の行」。**偽の行は、この回だけの目印を持つ**ので、並べて走るほかのテストの行と混ざらない。
    ///
    /// **操作ログの書き出しの口でも符号化する**（`Logging.ToOperationLine`）が、#657 の後は制御文字を含む利用者を作れないので、
    /// その口は単体テスト（`OperationLogLineTests`）で測る。**一括取り込み・外部の名前**は、同じ確かめ（`UserIdentifier.IsValidUserName`）を通るので、単体テスト（`UserIdentifierTests`）で測る。
    /// </remarks>
    public class UserNameControlCharacterTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UserNameControlCharacterTests(ITestOutputHelper output) : base(output) { }

        #region RT-657.1

        /// <summary>RT-657.1 サインアップで、制御文字を含む利用者名を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65701_サインアップで制御文字を含む利用者名を断る(string targetKey)
        {
            using (IdPClient admin = await this.AdminClientAsync(targetKey))
            using (IdPClient client = this.Client(targetKey))
            {
                Names n = UserNameControlCharacterTests.NewNames();

                TestReport r = this.Report("RT-657.1",
                    "**サインアップで、改行を含む利用者名を断り、画面に理由を出す。利用者は作られず、操作ログに偽の行が入らない**",
                    "**以前は作られ、その名前を書く操作ログの行（`… has signed up.` など）が分かれて、偽の行が行の頭から入った**（ログの偽造）。",
                    "OWASP ASVS 5.0.0 2.2.1・16.4.1 / #657");

                r.Target("POST /Account/Register（利用者名 = " + n.Prefix + " + CR LF + 偽の行）");

                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) サインアップを送る");

                    HttpResponseMessage get = await client.GetAsync("/Account/Register");
                    string formBody = await get.Content.ReadAsStringAsync();

                    Skip.IfNot(get.StatusCode == HttpStatusCode.OK && Html.HasField(formBody, "ConfirmPassword"),
                        "サインアップ画面が開きません（EnableSignupProcess を確認）。");

                    string password = client.Config.Get("TestUserPWD");

                    HttpResponseMessage post = await client.PostFormAsync("/Account/Register", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(formBody) },
                        { "Name", n.Bad },
                        { "Email", n.Prefix + "@example.org" },
                        { "Password", password },
                        { "ConfirmPassword", password }
                    });

                    string body = await post.Content.ReadAsStringAsync();

                    r.Verify("サインアップの画面が出し直される（確認のメールの画面にならない）",
                        Html.HasField(body, "ConfirmPassword"),
                        "出し直し", Html.HasField(body, "ConfirmPassword") ? "出し直し" : "**別の画面**（" + (int)post.StatusCode + "）");

                    await this.VerifyRejectedAsync(r, admin, body, n);
                }
                finally
                {
                    await UsersAdmin.DeleteContainingAsync(admin, n.Prefix);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-657.2

        /// <summary>RT-657.2 利用者名の変更で、制御文字を含む利用者名を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65702_利用者名の変更で制御文字を含む利用者名を断る(string targetKey)
        {
            using (IdPClient admin = await this.AdminClientAsync(targetKey))
            {
                Names n = UserNameControlCharacterTests.NewNames();
                string password = admin.Config.Get("TestUserPWD");

                TestReport r = this.Report("RT-657.2",
                    "**利用者の管理画面の利用者名の変更で、改行を含む利用者名を断り、画面に理由を出す。利用者名は変わらず、操作ログに偽の行が入らない**",
                    "**以前は変更が通り、その名前を書く操作ログの行（`… has changed own user name.` など）が分かれた**（ログの偽造）。",
                    "OWASP ASVS 5.0.0 2.2.1・16.4.1 / #657");

                r.Target("利用者 " + n.Prefix + " を作り、" + n.Prefix + " + CR LF + 偽の行 に変えようとする");

                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) 使い捨ての利用者を作る");

                    HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, n.Prefix, n.Prefix + "@example.org", "User");

                    Assert.True(UserNameControlCharacterTests.IsRedirect(created), "前提: 利用者を作れること");

                    r.Step("(2) 利用者名を、改行を含む名前に変えようとする");

                    using (IdPClient user = this.Client(targetKey))
                    {
                        Assert.True(await user.TrySignInAsync(n.Prefix, password), "前提: 作った利用者でサインインできること");

                        string html = await user.GetStringAsync("/Manage/ChangeUserName");

                        Assert.False(string.IsNullOrEmpty(html), "前提: /Manage/ChangeUserName が開くこと");

                        HttpResponseMessage changed = await user.PostFormAsync("/Manage/ChangeUserName", new Dictionary<string, string>()
                        {
                            { "__RequestVerificationToken", Html.Antiforgery(html) },
                            { "UserNameForEdit", n.Bad },
                            { "Password", password }
                        });

                        string body = await changed.Content.ReadAsStringAsync();

                        r.Verify("変更が断られ、画面が出し直される（リダイレクトしない）",
                            !UserNameControlCharacterTests.IsRedirect(changed),
                            "再表示", ((int)changed.StatusCode).ToString()
                                + (UserNameControlCharacterTests.IsRedirect(changed) ? "（**変更が通った**）" : ""));

                        await this.VerifyRejectedAsync(r, admin, body, n);

                        string form = await user.GetStringAsync("/Manage/ChangeUserName");

                        r.VerifyEqual("利用者名は元のまま", n.Prefix, Html.FieldValue(form, "UserNameForEdit") ?? "（無し）");
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteContainingAsync(admin, n.Prefix);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-657.3

        /// <summary>RT-657.3 管理者の利用者の作成で、制御文字を含む利用者名を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65703_管理者の作成で制御文字を含む利用者名を断る(string targetKey)
        {
            using (IdPClient admin = await this.AdminClientAsync(targetKey))
            {
                Names n = UserNameControlCharacterTests.NewNames();

                TestReport r = this.Report("RT-657.3",
                    "**管理者の利用者の作成（`/UsersAdmin/Create`）で、改行を含む利用者名を断り、画面に理由を出す。利用者は作られず、操作ログに偽の行が入らない**",
                    "**以前は作られた**（ログの偽造。画面を通らない一括取り込みも、同じ確かめを通る）。",
                    "OWASP ASVS 5.0.0 2.2.1・16.4.1 / #657");

                r.Target("POST /UsersAdmin/Create（利用者名 = " + n.Prefix + " + CR LF + 偽の行）");

                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) 改行を含む利用者名で作ろうとする");

                    HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, n.Bad, n.Prefix + "@example.org", "User");
                    string body = await created.Content.ReadAsStringAsync();

                    r.Verify("作成が断られ、画面が出し直される（リダイレクトしない）",
                        !UserNameControlCharacterTests.IsRedirect(created),
                        "再表示", ((int)created.StatusCode).ToString()
                            + (UserNameControlCharacterTests.IsRedirect(created) ? "（**作成が通った**）" : ""));

                    await this.VerifyRejectedAsync(r, admin, body, n);
                }
                finally
                {
                    await UsersAdmin.DeleteContainingAsync(admin, n.Prefix);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-657.4

        /// <summary>RT-657.4 管理者の利用者の編集で、制御文字を含む利用者名へ変えるのを断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65704_管理者の編集で制御文字を含む利用者名を断る(string targetKey)
        {
            using (IdPClient admin = await this.AdminClientAsync(targetKey))
            {
                Names n = UserNameControlCharacterTests.NewNames();

                TestReport r = this.Report("RT-657.4",
                    "**管理者の利用者の編集（`/UsersAdmin/Edit`）で、改行を含む利用者名へ変えるのを断り、画面に理由を出す。利用者名は元のまま、操作ログに偽の行が入らない**",
                    "**以前は変えられた**（ログの偽造）。",
                    "OWASP ASVS 5.0.0 2.2.1・16.4.1 / #657");

                r.Target("POST /UsersAdmin/Edit（" + n.Prefix + " を " + n.Prefix + " + CR LF + 偽の行 に変えようとする）");

                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) 管理画面で利用者 " + n.Prefix + " を作る");

                    HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, n.Prefix, n.Prefix + "@example.org", "User");
                    Assert.True(UserNameControlCharacterTests.IsRedirect(created),
                        "前提: 利用者を作れること（HTTP " + (int)created.StatusCode + "）");

                    string index = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();
                    string id = UsersAdmin.FindId(index, n.Prefix);
                    Assert.False(string.IsNullOrEmpty(id), "前提: 作った利用者の id が一覧に在ること");

                    r.Step("(2) 改行を含む利用者名へ変えようとする");

                    HttpResponseMessage edited = await UsersAdmin.EditAsync(admin, id, n.Bad, n.Prefix + "@example.org", "User");
                    string body = await edited.Content.ReadAsStringAsync();

                    r.Verify("変更が断られ、画面が出し直される（リダイレクトしない）",
                        !UserNameControlCharacterTests.IsRedirect(edited),
                        "再表示", ((int)edited.StatusCode).ToString()
                            + (UserNameControlCharacterTests.IsRedirect(edited) ? "（**変更が通った**）" : ""));

                    await this.VerifyRejectedAsync(r, admin, body, n);

                    string after = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();

                    r.Verify("利用者名は元のまま（一覧に元の名前の行が在る）",
                        !string.IsNullOrEmpty(UsersAdmin.FindId(after, n.Prefix)),
                        "在る", string.IsNullOrEmpty(UsersAdmin.FindId(after, n.Prefix)) ? "**無い**" : "在る");
                }
                finally
                {
                    await UsersAdmin.DeleteContainingAsync(admin, n.Prefix);
                }

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>この回だけの名前</summary>
        private sealed class Names
        {
            /// <summary>この回だけの前半（本物の行に現れる）</summary>
            public string Prefix { get; set; }

            /// <summary>偽の行にだけ現れる目印</summary>
            public string ForgedMarker { get; set; }

            /// <summary>入れる利用者名（前半 + CR LF + 偽の行。47 文字。画面の上限（64 文字）に収め、長さではなく制御文字で断られるようにする）</summary>
            public string Bad { get; set; }
        }

        /// <summary>この回だけの名前を作る</summary>
        /// <returns>名前</returns>
        private static Names NewNames()
        {
            string id = Guid.NewGuid().ToString("N").Substring(0, 8);
            string marker = "rt657f" + id;

            return new Names()
            {
                Prefix = "e2e_rt657_" + id,
                ForgedMarker = marker,
                Bad = "e2e_rt657_" + id + "\r\n[2027-01-02] " + marker
            };
        }

        /// <summary>断ったことの共通の確かめ（理由・利用者が居ない・偽の行が無い）</summary>
        /// <param name="r">報告</param>
        /// <param name="admin">管理者の client</param>
        /// <param name="body">断った画面の本文</param>
        /// <param name="n">名前</param>
        /// <returns>Task</returns>
        private async Task VerifyRejectedAsync(TestReport r, IdPClient admin, string body, Names n)
        {
            string summary = WebUtility.HtmlDecode(Html.ErrorSummary(body) ?? "");
            bool namesReason = summary.Contains("制御文字") || summary.Contains("control characters");

            r.Verify("理由（利用者名に制御文字は使えない）を出す", namesReason,
                "制御文字を挙げた理由", summary.Length == 0 ? "（無し）" : summary);

            string index = WebUtility.HtmlDecode(await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync());
            bool exists = index.Contains(n.ForgedMarker);

            r.Verify("改行を含む名前の利用者は居ない", !exists, "居ない", exists ? "**居る**" : "居ない");

            SiteLog.Refusal forged = await SiteLog.ForgedLineAsync(admin.Config, n.ForgedMarker, n.Prefix);

            if (forged.Readable)
            {
                r.VerifyEqual("操作ログの、この回の偽の行（名前の改行で分かれた行）", "無し", forged.Code == null ? "無し" : "**在る**");
            }
            else
            {
                r.Observe("操作ログの、この回の偽の行", "読めない（" + forged.WhyUnreadable + "）");
            }
        }

        /// <summary>管理者でサインインした client</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>client</returns>
        private async Task<IdPClient> AdminClientAsync(string targetKey)
        {
            IdPClient client = this.Client(targetKey);
            await client.SignInAsAdministratorAsync();

            return client;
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

        #endregion
    }
}
