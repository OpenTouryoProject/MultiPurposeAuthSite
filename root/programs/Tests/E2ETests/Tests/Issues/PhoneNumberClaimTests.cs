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
//* クラス名        ：PhoneNumberClaimTests
//* クラス日本語名  ：RT-479 確かめ済みの phone_number は E.164 の形（OIDC Core 1.0 §5.1）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規（#479）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-479. **確かめ済みの `phone_number` は E.164 の形**（OIDC Core 1.0 §5.1）。
    /// </summary>
    /// <remarks>
    /// **OIDC Core 1.0 §5.1**（`phone_number_verified`）：「When true, the phone_number Claim MUST be in E.164 format」。
    /// **以前は、画面の入力をそのまま保存して `phone_number` に出し、SMS は先頭に `+` を付けて送っていた**ので、
    /// 確かめ済みの番号が `+` の無い形で出ていた。**入力で E.164 にそろえて保存する**ようにした（#479）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-479.1`** | **区切りを含む入力を E.164 にそろえて SMS を送り、確かめた後の `phone_number` が E.164 の形で、`phone_number_verified` が true** |
    /// | **`RT-479.2`** | **国番号の無い入力は、画面で断る**（SMS を送らず、番号を保存しない） |
    ///
    /// - **使い捨ての利用者を、その都度ひとつ作る**（`RT-277.*` と同じ。種データの利用者は電話番号を持たない前提で、ほかのテストが測る。`RT-354.1`）
    /// - **SMS のコードは、送信箱から読む**（`IsDebug` では、SMS をメールの送信箱に書く。`TestOutbox.CaptureSms`）
    /// - **電話番号は、回ごとに変える**（同じ番号へは続けて送らない。`MailThrottle`）
    /// </remarks>
    public class PhoneNumberClaimTests : TargetTestBase
    {
        /// <summary>SMS を待つ長さ</summary>
        private static readonly TimeSpan SmsTimeout = TimeSpan.FromSeconds(15);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PhoneNumberClaimTests(ITestOutputHelper output) : base(output) { }

        #region RT-479.1

        /// <summary>RT-479.1 確かめ済みの phone_number は E.164 の形</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47901_確かめ済みのphone_numberはE164の形(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                await admin.SignInAsAdministratorAsync();

                string name = PhoneNumberClaimTests.UniqueName();
                string password = admin.Config.Get("TestUserPWD");
                string digits = PhoneNumberClaimTests.UniqueDigits();
                string input = "+81 90-" + digits.Substring(0, 4) + "-" + digits.Substring(4, 4);
                string e164 = "+8190" + digits;

                TestReport r = this.Report("RT-479.1",
                    "**区切りを含む電話番号を、E.164 の形にそろえて SMS で確かめる。確かめ済みの `phone_number` は E.164 の形で、`phone_number_verified` は true**",
                    "**OIDC Core 1.0 §5.1 は、`phone_number_verified` が true なら `phone_number` を E.164 の形にすることを MUST で求める。**"
                    + "**以前は入力のまま保存して出し、SMS は先頭に `+` を付けて送っていた**ので、確かめ済みの番号が `+` の無い形で出ていた。"
                    + "**入力で、区切り（空白・`-`）を取り除いてそろえる**（#479）。",
                    "OIDC Core 1.0 §5.1 / #479");

                r.Target("利用者 " + name + "・電話番号 " + input + " / POST /Manage/AddPhoneNumber・/Manage/VerifyPhoneNumber / /userinfo（client_name="
                    + KnownClients.MvcSample + "。scope=openid phone）");

                MailOutbox.SkipIfUnavailable(admin.Target);
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) 使い捨ての利用者を作り、サインインする");

                    Assert.True(PhoneNumberClaimTests.IsRedirect(
                        await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "User")),
                        "前提: 利用者を作れること");

                    using (IdPClient user = this.Client(targetKey))
                    {
                        Assert.True(await user.TrySignInAsync(name, password),
                            "前提: 作った利用者でサインインできること");

                        //  **手順の文面に、回ごとに変わる番号を入れない**（`TESTCASES.md` に載る。番号は対象の行に出す）。
                        r.Step("(2) 区切りを含む形（+81 90-XXXX-XXXX）で、電話番号を送る");

                        HttpResponseMessage added = await PhoneNumberClaimTests.PostAsync(
                            user, "/Manage/AddPhoneNumber", "/Manage/AddPhoneNumber",
                            new Dictionary<string, string>()
                            {
                                { "Number", input },
                                { "password", password }
                            });

                        string location = added.Headers.Location == null ? "" : added.Headers.Location.ToString();

                        r.Verify("確かめの画面へ、E.164 の形の番号を渡す",
                            PhoneNumberClaimTests.IsRedirect(added)
                                && location.Contains("PhoneNumber=" + Uri.EscapeDataString(e164)),
                            "PhoneNumber=" + Uri.EscapeDataString(e164),
                            ((int)added.StatusCode).ToString() + " " + location);

                        r.Step("(3) 送信箱から、E.164 の形の宛先に届いた SMS のコードを読む");

                        MailOutbox.Message sms = await MailOutbox.WaitForAsync(user.Target, e164, null, SmsTimeout);

                        r.Verify("E.164 の形の宛先に SMS が届く", sms != null,
                            e164, sms == null ? "**届かない**" : "届いた");
                        Assert.NotNull(sms);

                        string code = MailOutbox.FindCode(sms);
                        Assert.False(string.IsNullOrEmpty(code), "前提: 本文にコードが在ること");

                        r.Step("(4) コードで、電話番号を確かめる");

                        HttpResponseMessage verified = await PhoneNumberClaimTests.PostAsync(
                            user, "/Manage/VerifyPhoneNumber?phoneNumber=" + Uri.EscapeDataString(e164),
                            "/Manage/VerifyPhoneNumber",
                            new Dictionary<string, string>()
                            {
                                { "PhoneNumber", e164 },
                                { "Code", code }
                            });

                        Assert.True(PhoneNumberClaimTests.IsRedirect(verified),
                            "前提: 確かめが済んで、管理画面へ戻ること（" + (int)verified.StatusCode + "）");

                        r.Step("(5) scope=openid phone で認可コードを引き換え、/userinfo を叩く");

                        JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(
                            user, KnownClients.MvcSample, "openid phone");

                        Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: access_token が返ること（" + token.ToString() + "）");

                        JsonResponse userinfo = await user.UserInfoAsync(token.AccessToken);

                        Assert.True(userinfo.IsJson, "前提: userinfo が JSON を返すこと（" + userinfo.ToString() + "）");

                        r.VerifyEqual("phone_number_verified は true", "True",
                            userinfo.KindOf("phone_number_verified").ToString());

                        r.VerifyEqual("phone_number は E.164 の形", e164,
                            userinfo.String("phone_number") ?? "（無し）");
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

        #region RT-479.2

        /// <summary>RT-479.2 国番号の無い電話番号は、画面で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47902_国番号の無い電話番号は画面で断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                await admin.SignInAsAdministratorAsync();

                string name = PhoneNumberClaimTests.UniqueName();
                string password = admin.Config.Get("TestUserPWD");
                string digits = PhoneNumberClaimTests.UniqueDigits();
                string input = "090-" + digits.Substring(0, 4) + "-" + digits.Substring(4, 4);

                TestReport r = this.Report("RT-479.2",
                    "**国番号の無い電話番号（" + "090-…" + "）は、入力の画面に戻して断る。SMS を送らず、番号を保存しない**",
                    "**E.164 の形にできない番号は受けない。国番号は補わない**（国ごとの規則を持たない。#479 で決めた）。"
                    + "**以前は `[Phone]` 属性の緩い確かめだけで、入力のまま保存していた。**",
                    "OIDC Core 1.0 §5.1 / #479");

                r.Target("利用者 " + name + "・電話番号 " + input + " / POST /Manage/AddPhoneNumber");

                MailOutbox.SkipIfUnavailable(admin.Target);
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) 使い捨ての利用者を作り、サインインする");

                    Assert.True(PhoneNumberClaimTests.IsRedirect(
                        await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "User")),
                        "前提: 利用者を作れること");

                    using (IdPClient user = this.Client(targetKey))
                    {
                        Assert.True(await user.TrySignInAsync(name, password),
                            "前提: 作った利用者でサインインできること");

                        r.Step("(2) 国番号の無い形（090-XXXX-XXXX）で、電話番号を送る");

                        HttpResponseMessage added = await PhoneNumberClaimTests.PostAsync(
                            user, "/Manage/AddPhoneNumber", "/Manage/AddPhoneNumber",
                            new Dictionary<string, string>()
                            {
                                { "Number", input },
                                { "password", password }
                            });

                        string body = await added.Content.ReadAsStringAsync();

                        r.Verify("入力の画面に戻す（確かめの画面へ進まない）",
                            !PhoneNumberClaimTests.IsRedirect(added) && Html.HasField(body, "Number"),
                            "入力の画面",
                            ((int)added.StatusCode).ToString() + " "
                                + (added.Headers.Location == null ? "" : added.Headers.Location.ToString()));

                        r.Step("(3) SMS を送っていない");

                        //  **SMS は応答の前に送り終える**（`AddPhoneNumber` が送信を待つ）。念のため少し待つ。
                        await Task.Delay(1000);

                        //  **宛先の形を決めずに数える**（`+090…`・区切りを取った形など、誤った形で送っても数え漏らさない。
                        //    別モデルのレビューで見つかった）。番号の加入者の部分（回ごとに変える 8 桁）で探す。
                        int sent = MailOutbox.CountWhere(user.Target, m =>
                            (m.Destination ?? "").Replace("-", "").Replace(" ", "").Contains(digits));

                        r.VerifyEqual("送った SMS の数", "0", sent.ToString());

                        r.Step("(4) /userinfo に phone_number が出ない（保存していない）");

                        JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(
                            user, KnownClients.MvcSample, "openid phone");

                        Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: access_token が返ること（" + token.ToString() + "）");

                        JsonResponse userinfo = await user.UserInfoAsync(token.AccessToken);

                        r.VerifyEqual("phone_number は無い", JsonValueKind.Undefined.ToString(),
                            userinfo.KindOf("phone_number").ToString());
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

        #region 部品

        /// <summary>画面を開いて AntiForgeryToken を取り、フォームを送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="getPath">トークンを取る画面のパス</param>
        /// <param name="postPath">送り先のパス</param>
        /// <param name="values">送る値</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostAsync(
            IdPClient client, string getPath, string postPath, Dictionary<string, string> values)
        {
            string html = await client.GetStringAsync(getPath);

            Assert.False(string.IsNullOrEmpty(html), "前提: " + getPath + " が開くこと");

            Dictionary<string, string> form = new Dictionary<string, string>(values)
            {
                { "__RequestVerificationToken", Html.Antiforgery(html) }
            };

            return await client.PostFormAsync(postPath, form);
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
            return "e2e_phone_" + Guid.NewGuid().ToString("N").Substring(0, 8);
        }

        /// <summary>この回だけの 8 桁の数字（電話番号の加入者番号に使う）</summary>
        /// <returns>8 桁の数字</returns>
        private static string UniqueDigits()
        {
            return ((uint)Guid.NewGuid().GetHashCode() % 100000000u).ToString("D8");
        }

        #endregion
    }
}
