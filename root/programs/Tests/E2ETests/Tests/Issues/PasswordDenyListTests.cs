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
//* クラス名        ：PasswordDenyListTests
//* クラス日本語名  ：RT-567 使わせないパスワード（よく使われる・文脈に固有の語）を、登録・変更・リセットで断る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#567）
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
    /// RT-567 利用者が決めるパスワードを、よく使われるパスワード（同梱の NCSC の上位 10 万件）と文脈に固有の語（利用者名・メアド）と照らして断る
    /// （OWASP ASVS 5.0.0 6.2.4・6.2.11。#567）。
    /// </summary>
    /// <remarks>
    /// **断る理由まで確かめる**（画面のエラーの文言）。**同じ利用者で、一覧に無いパスワードなら通ること**も見る（断ったのが一覧のためだと分かるように）。
    /// **一覧のパスワードは、文字の組み合わせの規則（記号・数字・小文字・大文字）にも通るもの**（`P@ssw0rd`）を使う
    /// （規則の設定が true の配備でも、規則より先に一覧で断ることを測れるように）。
    /// 照合の中身（件数・大文字小文字・配備が足す一覧）は、単体テストの `PasswordDenyListTests` が測る。
    /// **利用者は使い捨て**（共有のテスト利用者のパスワードを変えない）。
    /// </remarks>
    public class PasswordDenyListTests : TargetTestBase
    {
        /// <summary>同梱の一覧に在り、文字の組み合わせの規則にも通るパスワード</summary>
        private const string CommonPassword = "P@ssw0rd";

        /// <summary>記号・数字・大文字を含まず、一覧に無いパスフレーズ</summary>
        private const string Passphrase = "glacierwindowmarbletuesday";

        /// <summary>よく使われるパスワードの説明（`ApplicationUserManager.ja.resx` の PasswordInDenyList。要求は ja-JP）</summary>
        private const string CommonMessage = "よく使われているため使えません";

        /// <summary>文脈に固有の語の説明（`ApplicationUserManager.ja.resx` の PasswordHasContextWord）</summary>
        private const string ContextMessage = "利用者名・メール アドレス・このサービスの名前を含めないでください";

        /// <summary>メールの待ち時間</summary>
        private static readonly TimeSpan MailTimeout = TimeSpan.FromSeconds(15);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PasswordDenyListTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-567.1 サインアップで、よく使われるパスワードと利用者名を含むパスワードを断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT5671_サインアップで使わせないパスワードを断る(string targetKey)
        {
            string userName = PasswordDenyListTests.UniqueName();
            string email = userName + "@example.com";

            TestReport r = this.Report("RT-567.1",
                "サインアップで、よく使われるパスワードと、利用者名を含むパスワードを断る",
                "**組み合わせの規則に通るパスワードでも、よく使われるもの（`P@ssw0rd`）は断る**（6.2.4）。"
                + "**利用者名を含むパスワードも断る**（6.2.11）。断る理由を画面のエラーで確かめ、"
                + "同じ利用者名で一覧に無いパスワードなら登録できること（断ったのが一覧のため）まで見る。",
                "ASVS 5.0.0 6.2.4 / ASVS 5.0.0 6.2.11 / #567");

            r.Target("POST /Account/Register（利用者名 e2e_rt567_<乱数>）");

            try
            {
                using (IdPClient client = this.Client(targetKey))
                {
                    r.Step("(1) よく使われるパスワード（P@ssw0rd）でサインアップを送る");

                    string common = await PasswordDenyListTests.PostRegisterAsync(client, userName, email, CommonPassword);

                    r.Verify("**登録されず、画面に一覧の理由が出る**",
                        Html.HasField(common, "ConfirmPassword") && WebUtility.HtmlDecode(common).Contains(CommonMessage),
                        "入力の画面と「" + CommonMessage + "」", Html.ErrorSummary(common));

                    r.Step("(2) 利用者名を含むパスワードでサインアップを送る");

                    string context = await PasswordDenyListTests.PostRegisterAsync(
                        client, userName, email, PasswordDenyListTests.WithUserName(userName));

                    r.Verify("**登録されず、画面に文脈に固有の語の理由が出る**",
                        Html.HasField(context, "ConfirmPassword") && WebUtility.HtmlDecode(context).Contains(ContextMessage),
                        "入力の画面と「" + ContextMessage + "」", Html.ErrorSummary(context));

                    r.Step("(3) 一覧に無いパスワード（TestUserPWD）でサインアップを送る");

                    string ok = await PasswordDenyListTests.PostRegisterAsync(
                        client, userName, email, client.Config.Get("TestUserPWD"));

                    r.Verify("**同じ利用者名でも、一覧に無いパスワードなら登録できる**（入力の画面に戻らない）",
                        !Html.HasField(ok, "ConfirmPassword"), "登録できる", Html.ErrorSummary(ok));
                }
            }
            finally
            {
                await PasswordDenyListTests.CleanUpAsync(this, targetKey, userName);
            }

            r.Done();
        }

        /// <summary>RT-567.2 パスワードの変更で、よく使われるパスワードと利用者名を含むパスワードを断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT5672_パスワードの変更で使わせないパスワードを断る(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt567_"))
            {
                TestReport r = this.Report("RT-567.2",
                    "パスワードの変更で、よく使われるパスワードと、利用者名を含むパスワードを断り、今のパスワードのまま残る",
                    "**変更・リセットも、登録と同じ照合を通る**（net48 は `ApplicationUserManager.UpdatePassword`、net10.0 は `DenyListPasswordValidator`）。"
                    + "断る理由を画面のエラーで確かめ、今のパスワードでサインインできるままであることまで見る。",
                    "ASVS 5.0.0 6.2.4 / ASVS 5.0.0 6.2.11 / #567");

                r.Target("POST /Manage/ChangePassword（使い捨ての利用者 e2e_rt567_<乱数>）");

                using (IdPClient client = user.Client())
                {
                    string password = client.Config.Get("TestUserPWD");

                    Assert.True(await client.TrySignInAsync(user.UserName, password), "前提: 使い捨ての利用者でサインインできること");

                    r.Step("(1) よく使われるパスワード（P@ssw0rd）へ変える");

                    HttpResponseMessage common = await PasswordDenyListTests.PostChangePasswordAsync(client, password, CommonPassword);
                    string commonBody = await common.Content.ReadAsStringAsync();

                    r.Verify("**変わらず、画面に一覧の理由が出る**",
                        common.StatusCode == HttpStatusCode.OK && WebUtility.HtmlDecode(commonBody).Contains(CommonMessage),
                        "HTTP 200 と「" + CommonMessage + "」", (int)common.StatusCode + " " + Html.ErrorSummary(commonBody));

                    r.Step("(2) 利用者名を含むパスワードへ変える");

                    HttpResponseMessage context = await PasswordDenyListTests.PostChangePasswordAsync(
                        client, password, PasswordDenyListTests.WithUserName(user.UserName));
                    string contextBody = await context.Content.ReadAsStringAsync();

                    r.Verify("**変わらず、画面に文脈に固有の語の理由が出る**",
                        context.StatusCode == HttpStatusCode.OK && WebUtility.HtmlDecode(contextBody).Contains(ContextMessage),
                        "HTTP 200 と「" + ContextMessage + "」", (int)context.StatusCode + " " + Html.ErrorSummary(contextBody));
                }

                r.Step("(3) 今のパスワードでサインインする");

                using (IdPClient after = user.Client())
                {
                    r.Verify("**今のパスワードでサインインできるまま**",
                        await after.TrySignInAsync(user.UserName, after.Config.Get("TestUserPWD")), "できる", "**できない**");
                }

                r.Done();
            }
        }

        /// <summary>RT-567.3 パスワードのリセットで、よく使われるパスワードを断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT5673_パスワードのリセットで使わせないパスワードを断る(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt567_"))
            {
                TestReport r = this.Report("RT-567.3",
                    "パスワードのリセットで、よく使われるパスワードを断り、今のパスワードのまま残る",
                    "**リセットはサインインせずにパスワードを決める口**なので、ここでも照らす。"
                    + "断る理由を画面のエラーで確かめ、今のパスワードでサインインできるままであることまで見る。",
                    "ASVS 5.0.0 6.2.4 / #567");

                r.Target("POST /Account/ResetPassword（使い捨ての利用者 e2e_rt567_<乱数>）");

                using (IdPClient client = user.Client())
                {
                    MailOutbox.SkipIfUnavailable(client.Target);

                    r.Step("(1) パスワードの失念を送り、送信箱からリセットのリンクを読む");

                    string forgot = await client.GetStringAsync("/Account/ForgotPassword");
                    await client.PostFormAsync("/Account/ForgotPassword", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(forgot) },
                        { "Email", user.Email }
                    });

                    MailOutbox.Message mail = await MailOutbox.WaitForAsync(client.Target, user.Email, "ResetPassword", MailTimeout);
                    Assert.True(mail != null, "前提: リセットのメールが届くこと");

                    string link = MailOutbox.FindUrl(mail, "/Account/ResetPassword");
                    Assert.False(string.IsNullOrEmpty(link), "前提: 本文にリセットのリンクが在ること");

                    r.Step("(2) リンクを踏み、よく使われるパスワード（P@ssw0rd）を送る");

                    HttpResponseMessage page = await client.GetAsync(client.ToLocalUrl(link));
                    string body = await page.Content.ReadAsStringAsync();

                    Dictionary<string, string> form = Html.HiddenInputs(body);
                    form["Email"] = user.Email;
                    form["Password"] = CommonPassword;
                    form["ConfirmPassword"] = CommonPassword;

                    HttpResponseMessage reset = await client.PostFormAsync(
                        AccountFlowTests.ActionOf(client, body, "/Account/ResetPassword"), form);
                    string resetBody = await reset.Content.ReadAsStringAsync();

                    r.Verify("**リセットされず、画面に一覧の理由が出る**",
                        WebUtility.HtmlDecode(resetBody).Contains(CommonMessage),
                        "「" + CommonMessage + "」", (int)reset.StatusCode + " " + Html.ErrorSummary(resetBody));
                }

                r.Step("(3) 今のパスワードでサインインする");

                using (IdPClient after = user.Client())
                {
                    r.Verify("**今のパスワードでサインインできるまま**",
                        await after.TrySignInAsync(user.UserName, after.Config.Get("TestUserPWD")), "できる", "**できない**");
                }

                r.Done();
            }
        }

        /// <summary>RT-567.4 文字の組み合わせを課さない（小文字だけの長いパスワードで登録できる）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT5674_文字の組み合わせを課さない(string targetKey)
        {
            string userName = PasswordDenyListTests.UniqueName();

            TestReport r = this.Report("RT-567.4",
                "文字の組み合わせ（記号・数字・小文字・大文字）を課さず、小文字だけの長いパスワードで登録できる",
                "**雛形の既定は、文字の組み合わせの規則を外す**（6.2.5。代わりに、よく使われるパスワードと文脈に固有の語で断る）。"
                + "記号・数字・大文字を含まない、一覧に無いパスフレーズで登録できることを見る。",
                "ASVS 5.0.0 6.2.5 / #567（雛形の既定）");

            r.Target("POST /Account/Register（利用者名 e2e_rt567_<乱数>、小文字だけの 26 文字）");

            try
            {
                using (IdPClient client = this.Client(targetKey))
                {
                    r.Step("(1) 小文字だけのパスフレーズでサインアップを送る");

                    string body = await PasswordDenyListTests.PostRegisterAsync(
                        client, userName, userName + "@example.com", Passphrase);

                    r.Verify("**登録できる**（入力の画面に戻らない）",
                        !Html.HasField(body, "ConfirmPassword"), "登録できる", Html.ErrorSummary(body));
                }
            }
            finally
            {
                await PasswordDenyListTests.CleanUpAsync(this, targetKey, userName);
            }

            r.Done();
        }

        /// <summary>利用者名を含み、文字の組み合わせの規則にも通るパスワード</summary>
        /// <param name="userName">利用者名</param>
        /// <returns>パスワード</returns>
        private static string WithUserName(string userName)
        {
            return "X-" + userName + "-9";
        }

        /// <summary>この回だけの利用者名を作る</summary>
        /// <returns>利用者名</returns>
        private static string UniqueName()
        {
            return "e2e_rt567_" + Guid.NewGuid().ToString("N").Substring(0, 8);
        }

        /// <summary>サインアップを送る（画面を開いて送る）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="userName">利用者名</param>
        /// <param name="email">メアド</param>
        /// <param name="password">パスワード</param>
        /// <returns>応答の本文</returns>
        private static async Task<string> PostRegisterAsync(IdPClient client, string userName, string email, string password)
        {
            HttpResponseMessage get = await client.GetAsync("/Account/Register");
            string formBody = await get.Content.ReadAsStringAsync();

            Skip.IfNot(get.StatusCode == HttpStatusCode.OK && Html.HasField(formBody, "ConfirmPassword"),
                "サインアップ画面が開きません（EnableSignupProcess を確認）。");

            HttpResponseMessage post = await client.PostFormAsync("/Account/Register", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(formBody) },
                { "Name", userName },
                { "Email", email },
                { "Password", password },
                { "ConfirmPassword", password }
            });

            return await post.Content.ReadAsStringAsync();
        }

        /// <summary>パスワードの変更を送る（画面を開いて送る）</summary>
        /// <param name="client">サインインした IdPClient</param>
        /// <param name="oldPassword">今のパスワード</param>
        /// <param name="newPassword">新しいパスワード</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostChangePasswordAsync(
            IdPClient client, string oldPassword, string newPassword)
        {
            string html = await client.GetStringAsync("/Manage/ChangePassword");

            return await client.PostFormAsync("/Manage/ChangePassword", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(html) },
                { "OldPassword", oldPassword },
                { "NewPassword", newPassword },
                { "ConfirmPassword", newPassword }
            });
        }

        /// <summary>後片付け : 管理画面から削除する（作られていなくてもよい）</summary>
        /// <param name="test">テスト</param>
        /// <param name="targetKey">対象</param>
        /// <param name="userName">利用者名</param>
        /// <returns>Task</returns>
        private static async Task CleanUpAsync(PasswordDenyListTests test, string targetKey, string userName)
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
    }
}
