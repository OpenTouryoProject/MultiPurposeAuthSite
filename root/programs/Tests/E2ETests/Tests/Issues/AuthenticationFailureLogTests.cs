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
//* クラス名        ：AuthenticationFailureLogTests
//* クラス日本語名  ：RT-654 サインイン・ROPC の失敗とロックアウトを、操作ログに残す
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/02  玄人 幸道         新規（#654）
//*  2027/01/02  玄人 幸道         RT-654.7（認可の失敗を、操作ログに残す）を足した（#654）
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
    /// RT-654 認証の失敗（サインインの画面のパスワード・ROPC）と認可の失敗（管理画面）を、操作ログに残す。
    /// </summary>
    /// <remarks>
    /// **以前は、成功（`has signed in.`）だけを書き、失敗とロックアウトは画面を返すだけだった**（OWASP ASVS 5.0.0 16.3.1。#654）。
    /// 行は `Authentication failed [method: …, reason: …, user: …, from: …]`（`Logging.MyAuthenticationFailureTrace`）。
    /// **利用者名はこの回だけの値にする**ので、並べて走るほかのテストの行と混ざらない。
    /// **画面の応答は変えない**（居ない利用者と居る利用者を、画面では見分けさせない。#294・#570）ので、画面の確かめは既存のテスト（RT-294.*）に任せる。
    /// </remarks>
    public class AuthenticationFailureLogTests : TargetTestBase
    {
        /// <summary>ロックアウトの画面の印（Views/Shared/Lockout.cshtml。`AccountFlowTests` と同じ）</summary>
        private const string LockoutMarker = "<hgroup>";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AuthenticationFailureLogTests(ITestOutputHelper output) : base(output) { }

        #region RT-654.1

        /// <summary>RT-654.1 サインインの画面で、パスワードを誤ると、操作ログに残る（パスワードは書かない）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65401_パスワードの誤りを操作ログに残す(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt654a_"))
            using (IdPClient client = user.Client())
            {
                TestReport r = this.Report("RT-654.1",
                    "**サインインの画面で、居る利用者のパスワードを誤ると、操作ログに `method: password, reason: wrong_password` の行が残る。行に、送ったパスワードは無い**",
                    "**以前は残さなかった**（成功だけを書いていた）。",
                    "OWASP ASVS 5.0.0 16.3.1・16.2.5 / #654");

                r.Target("POST /Account/Login（利用者 = " + user.UserName + "、誤ったパスワード）");

                string wrong = "rt654wrong" + Guid.NewGuid().ToString("N").Substring(0, 8);

                r.Step("(1) 誤ったパスワードで送る");

                HttpResponseMessage post = await AccountFlowTests.PostLoginAsync(client, user.UserName, wrong);
                Assert.True(post.StatusCode == HttpStatusCode.OK, "前提: 画面が出し直されること（HTTP " + (int)post.StatusCode + "）");

                r.Step("(2) 操作ログの行を読む");

                SiteLog.Refusal found = await SiteLog.AuthenticationFailureAsync(client.Config, user.UserName, true);

                if (AuthenticationFailureLogTests.ObserveIfUnreadable(r, found))
                {
                    r.Verify("操作ログに、パスワードの誤りの行が残る", found.Code == "password/wrong_password",
                        "password/wrong_password", found.Code ?? "**行が無い**");

                    SiteLog.Refusal leaked = await SiteLog.ForgedLineAsync(client.Config, wrong, "\u0001");

                    r.Verify("操作ログのどの行にも、送ったパスワードは無い", leaked.Code == null,
                        "無し", leaked.Code == null ? "無し" : "**在る**");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-654.2

        /// <summary>RT-654.2 居ない利用者名で送ると、入れた値と一緒に操作ログに残る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65402_居ない利用者を操作ログに残す(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                string unknown = "e2e_rt654b_" + Guid.NewGuid().ToString("N").Substring(0, 8);

                TestReport r = this.Report("RT-654.2",
                    "**サインインの画面で、居ない利用者名で送ると、操作ログに `reason: unknown_user` と入れた値（`entered: \"…\"`）の行が残る**",
                    "**以前は残さなかった。** 画面の文言は、居る利用者のパスワードの誤りと同じ（#294）。**ログでは見分ける**（吹き付けに気付くため。人の判断で、入れた値を 64 文字で切って書く）。",
                    "OWASP ASVS 5.0.0 16.3.1 / #654");

                r.Target("POST /Account/Login（利用者名 = " + unknown + "。居ない）");

                r.Step("(1) 居ない利用者名で送る");

                HttpResponseMessage post = await AccountFlowTests.PostLoginAsync(client, unknown, "rt654" + Guid.NewGuid().ToString("N"));
                Assert.True(post.StatusCode == HttpStatusCode.OK, "前提: 画面が出し直されること（HTTP " + (int)post.StatusCode + "）");

                r.Step("(2) 操作ログの行を読む");

                SiteLog.Refusal found = await SiteLog.AuthenticationFailureAsync(client.Config, unknown, false);

                if (AuthenticationFailureLogTests.ObserveIfUnreadable(r, found))
                {
                    r.Verify("操作ログに、居ない利用者の行が、入れた値と一緒に残る", found.Code == "password/unknown_user",
                        "password/unknown_user", found.Code ?? "**行が無い**");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-654.3

        /// <summary>RT-654.3 パスワードを続けて誤ると、ロックアウトが掛かったことと、その後の試みが操作ログに残る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65403_ロックアウトを操作ログに残す(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt654c_"))
            using (IdPClient client = user.Client())
            {
                int max = AuthenticationFailureLogTests.SettingOf(client, "MaxFailedAccessAttemptsBeforeLockout", 0);

                Skip.If(max <= 0 || 50 < max,
                    "MaxFailedAccessAttemptsBeforeLockout が " + max + " で、測れません（0 は数えない配備）。");

                TestReport r = this.Report("RT-654.3",
                    "**パスワードを続けて誤ってロックアウトが掛かると、操作ログに `reason: lockout_started` の行が残り、その後の試みは `reason: locked_out` で残る**",
                    "**以前は、ロックアウトの画面を返すだけで、ログに残さなかった**（ロックアウトの数えは、ストアの中にしか無かった）。",
                    "OWASP ASVS 5.0.0 16.3.1 / #654");

                r.Target("POST /Account/Login（利用者 = " + user.UserName + "、上限 " + max + " 回）");

                r.Step("(1) ロックアウトの画面になるまで、誤ったパスワードを送る");

                bool lockedOut = false;
                int tries = 0;

                while (tries < max + 1 && !lockedOut)
                {
                    tries++;
                    HttpResponseMessage post = await AccountFlowTests.PostLoginAsync(client, user.UserName, "rt654x" + tries);
                    lockedOut = (await post.Content.ReadAsStringAsync()).Contains(LockoutMarker);
                }

                Skip.IfNot(lockedOut, tries + " 回誤ってもロックアウトしません（UserLockoutEnabledByDefault を確認）。");

                r.Step("(2) もう一度送る（ロックアウトの間の試み）");

                HttpResponseMessage again = await AccountFlowTests.PostLoginAsync(client, user.UserName, "rt654y");
                bool stillLocked = (await again.Content.ReadAsStringAsync()).Contains(LockoutMarker);

                r.Step("(3) 操作ログの行を読む");

                SiteLog.Refusal started = await SiteLog.AuthenticationFailureAsync(client.Config, user.UserName, true, "lockout_started");

                if (AuthenticationFailureLogTests.ObserveIfUnreadable(r, started))
                {
                    r.Verify("操作ログに、ロックアウトが掛かった行が残る（" + tries + " 回目）", started.Code == "password/lockout_started",
                        "password/lockout_started", started.Code ?? "**行が無い**");

                    SiteLog.Refusal during = await SiteLog.AuthenticationFailureAsync(client.Config, user.UserName, true, "locked_out");

                    if (stillLocked)
                    {
                        r.Verify("操作ログに、ロックアウトの間の試みの行が残る", during.Code == "password/locked_out",
                            "password/locked_out", during.Code ?? "**行が無い**");
                    }
                    else
                    {
                        //  **窓を過ぎてから届いたら、ロックアウトは解けている**（#331。合否に使わない）
                        r.Observe("ロックアウトの間の試みの行（2 回目の送信が窓を過ぎて、ロックアウトが解けていた）", during.Code ?? "行が無い");
                    }
                }

                r.Done();
            }
        }

        #endregion

        #region RT-654.4

        /// <summary>RT-654.4 ROPC で、パスワードの誤りと居ない利用者が、クライアントと一緒に操作ログに残る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65404_ROPCの失敗を操作ログに残す(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                //  **ROPC は雛形の既定で無効**（#220）。有効な環境でだけ測る。
                await Flows.SkipIfGrantTypeNotSupportedAsync(admin, "password");
            }

            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt654d_"))
            using (IdPClient client = user.Client())
            {
                string unknown = "e2e_rt654e_" + Guid.NewGuid().ToString("N").Substring(0, 8);

                TestReport r = this.Report("RT-654.4",
                    "**`/token` の `grant_type=password` で、パスワードを誤ると `method: ropc, reason: wrong_password`、居ない利用者名なら `reason: unknown_user` の行が、クライアントと一緒に操作ログに残る**",
                    "**以前は、2FA・未確認のメアドなどで断った分だけを書き、パスワードの誤りと居ない利用者は残さなかった。** 応答はどちらも `invalid_grant`（#443）。",
                    "OWASP ASVS 5.0.0 16.3.1 / RFC 6749 §5.2 / #654");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("POST /token（grant_type=password。利用者 = " + user.UserName + " / " + unknown + "。クライアント = " + reg.ClientId + "）");

                r.Step("(1) 居る利用者で、誤ったパスワードを送る");

                JsonResponse wrong = await AuthenticationFailureLogTests.PasswordGrantAsync(client, reg, user.UserName, "rt654" + Guid.NewGuid().ToString("N"));
                Assert.True(wrong.StatusCode == HttpStatusCode.BadRequest, "前提: 断られること（HTTP " + (int)wrong.StatusCode + "）");

                r.Step("(2) 居ない利用者名で送る");

                JsonResponse none = await AuthenticationFailureLogTests.PasswordGrantAsync(client, reg, unknown, "rt654" + Guid.NewGuid().ToString("N"));
                Assert.True(none.StatusCode == HttpStatusCode.BadRequest, "前提: 断られること（HTTP " + (int)none.StatusCode + "）");

                r.Step("(3) 操作ログの行を読む");

                SiteLog.Refusal foundWrong = await SiteLog.AuthenticationFailureAsync(client.Config, user.UserName, true);

                if (AuthenticationFailureLogTests.ObserveIfUnreadable(r, foundWrong))
                {
                    r.Verify("操作ログに、ROPC のパスワードの誤りの行が残る", foundWrong.Code == "ropc/wrong_password",
                        "ropc/wrong_password", foundWrong.Code ?? "**行が無い**");

                    SiteLog.Refusal foundNone = await SiteLog.AuthenticationFailureAsync(client.Config, unknown, false);

                    r.Verify("操作ログに、ROPC の居ない利用者の行が残る", foundNone.Code == "ropc/unknown_user",
                        "ropc/unknown_user", foundNone.Code ?? "**行が無い**");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-654.7

        /// <summary>RT-654.7 ロールの無い利用者が管理画面を開くと、断ったことが操作ログに残る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65407_認可の失敗を操作ログに残す(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt654f_"))
            using (IdPClient client = user.Client())
            {
                TestReport r = this.Report("RT-654.7",
                    "**管理のロールの無い利用者が、利用者の管理画面（`/UsersAdmin`）と、ロールで閉じた画面（`[Authorize(Roles = …)]` の `/Manage/Saml2OAuth2DataList`）を開くと、"
                    + "操作ログに `Authorization failed [resource: …, reason: forbidden, user: …]` の行が残る**",
                    "**以前は、断るだけで残さなかった**（管理画面はエラーの画面、ロールで閉じた画面は既定の転送）。**画面の応答は変えない。**",
                    "OWASP ASVS 5.0.0 16.3.2 / #654");

                r.Target("利用者 = " + user.UserName + "（ロール User）");

                r.Step("(1) サインインする");

                Assert.True(await client.TrySignInAsync(user.UserName, client.Config.Get("TestUserPWD")),
                    "前提: 使い捨ての利用者でサインインできること");

                r.Step("(2) 利用者の管理画面を開く");

                HttpResponseMessage admin = await client.GetAsync("/UsersAdmin/Index");
                r.Observe("利用者の管理画面の応答", ((int)admin.StatusCode).ToString());

                r.Step("(3) ロールで閉じた画面を開く");

                HttpResponseMessage roled = await client.GetAsync("/Manage/Saml2OAuth2DataList");
                r.Observe("ロールで閉じた画面の応答", ((int)roled.StatusCode).ToString());

                r.Verify("ロールで閉じた画面は開かない（HTTP 200 にならない）", roled.StatusCode != HttpStatusCode.OK,
                    "200 以外", ((int)roled.StatusCode).ToString());

                r.Step("(4) 操作ログの行を読む");

                SiteLog.Refusal foundAdmin = await SiteLog.AuthorizationFailureAsync(client.Config, user.UserName, "UsersAdmin");

                if (AuthenticationFailureLogTests.ObserveIfUnreadable(r, foundAdmin))
                {
                    r.Verify("操作ログに、利用者の管理画面を断った行が残る", foundAdmin.Code == "forbidden",
                        "forbidden", foundAdmin.Code ?? "**行が無い**");

                    SiteLog.Refusal foundRoled = await SiteLog.AuthorizationFailureAsync(client.Config, user.UserName, "Saml2OAuth2DataList");

                    r.Verify("操作ログに、ロールで閉じた画面を断った行が残る", foundRoled.Code == "forbidden",
                        "forbidden", foundRoled.Code ?? "**行が無い**");
                }

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>操作ログを読めなければ、観測に落とす（読めたら true）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="found">読んだ結果</param>
        /// <returns>読めたか</returns>
        private static bool ObserveIfUnreadable(TestReport r, SiteLog.Refusal found)
        {
            if (!found.Readable)
            {
                r.Observe("操作ログ（読めない）", found.WhyUnreadable);
            }

            return found.Readable;
        }

        /// <summary>設定の値（環境変数 → 構成ファイル）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="key">キー</param>
        /// <param name="fallback">無いときの値</param>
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

        /// <summary>`/token` を `grant_type=password` で叩く</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント登録</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード（出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        private static Task<JsonResponse> PasswordGrantAsync(
            IdPClient client, ClientRegistration reg, string userName, string password)
        {
            return client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "password" },
                { "username", userName },
                { "password", password },
                { "scope", "email" },
                { "client_id", reg.ClientId },
                { "client_secret", reg.ClientSecret }
            });
        }

        #endregion
    }
}
