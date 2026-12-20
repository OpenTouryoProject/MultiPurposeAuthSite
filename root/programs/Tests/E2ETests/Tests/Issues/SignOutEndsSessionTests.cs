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
//* クラス名        ：SignOutEndsSessionTests
//* クラス日本語名  ：RT-559 サインアウトは、サーバの側でもセッションを終える
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#559）
//*  2026/12/18  玄人 幸道         /Account/Logout は POST だけでサインアウトするので、SignOutAsync で POST する（#568）
//*  2026/12/21  玄人 幸道         サインアウトはその端末のセッションだけを終えるので、別にサインインしたセッションが残ることを確かめるようにした（#579）
//**********************************************************************************

using System;
using System.Globalization;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-559 サインアウト（`/Account/Logout`・`/end_session`）は、ブラウザの Cookie を消すだけでなく、サーバの側でもセッションを終える。
    /// </summary>
    /// <remarks>
    /// **認証 Cookie は自己完結のチケット**で、**以前はサインアウトで Cookie を消すだけだった**ので、
    /// **サインアウトの前に写した Cookie は、サインアウトの後もサインインした状態として通った**（#559。OWASP ASVS 5.0.0 7.4.1）。
    /// **いまはサインアウトで、その端末のセッションの記録を消し**（#579。`UserSessionProvider`）、要求の確かめで、記録の無いチケットを断る。
    ///
    /// - **写した Cookie**（同じチケット）が断られ、**別にサインインしたセッション**（ほかの端末）は**サインインしたまま**であることを測る。
    ///   **その端末のセッションだけを終えるのは人の判断**（#579）。**#559 から #579 までは、サインアウトで SecurityStamp を変え、ほかのセッションも終えていた**
    /// - **記録は要求のたびに確かめるので、写した Cookie はすぐに断られる。** 上限は、SecurityStamp の確かめの間隔に余裕（`MarginSeconds`）を足した長さのまま
    /// - **別のセッションは、上限まで 1 秒ごとに見続ける**（#559 の作りなら、その間に断られる。1 回だけ見ると、net48 版では確かめの前に見て通ることがあった）
    /// - **使い捨ての利用者で回す**（`ThrowawayUser`）
    /// - **#559 の前は、写した Cookie が、上限まで待っても通ったまま。**
    /// </remarks>
    public class SignOutEndsSessionTests : TargetTestBase
    {
        /// <summary>確かめの間隔に足す余裕（秒）</summary>
        private const int MarginSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SignOutEndsSessionTests(ITestOutputHelper output) : base(output) { }

        #region RT-559.1

        /// <summary>RT-559.1 /Account/Logout の後、写した Cookie は断られ、ほかのセッションは残る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT559_1_Logoutの後は写したCookieが断られほかのセッションは残る(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt559_");

            TestReport r = this.Report("RT-559.1",
                "/Account/Logout の後、サインアウトの前に写した認証 Cookie はサインインした状態として通らず、同じ利用者が別にサインインしたセッションはサインインしたまま",
                "**認証 Cookie は自己完結のチケット**なので、**Cookie を消すだけでは、写した Cookie がサインアウトの後も通る**。"
                + "**サインアウトで、その端末のセッションの記録を消し、記録の無いチケットを断る**（#579）。**ほかの端末のセッションは終えない**（人の判断。#579。#559 から #579 までは SecurityStamp を変え、ほかのセッションも終えていた）。",
                "OWASP ASVS 5.0.0 7.4.1 / #559 / #579");

            r.Target("POST /Account/Logout → 写した Cookie・ほかのセッションで GET /Manage/Index（利用者 = " + user.UserName + "）");

            await this.MeasureAsync(r, user, async (signedIn) =>
            {
                HttpResponseMessage res = await signedIn.SignOutAsync();
                r.Observe("/Account/Logout の状態コード", ((int)res.StatusCode).ToString());
            });

            r.Done();
        }

        #endregion

        #region RT-559.2

        /// <summary>RT-559.2 /end_session の後、写した Cookie は断られ、ほかのセッションは残る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT559_2_end_sessionの後は写したCookieが断られほかのセッションは残る(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt559_");

            TestReport r = this.Report("RT-559.2",
                "/end_session（確認の画面で「はい」）の後、サインアウトの前に写した認証 Cookie はサインインした状態として通らず、同じ利用者が別にサインインしたセッションはサインインしたまま",
                "**RP-Initiated Logout の口も、/Account/Logout と同じくサインアウトする**ので、同じくサーバの側でもその端末のセッションを終える（`RT-559.1` と同じ確かめ。#579）。",
                "OWASP ASVS 5.0.0 7.4.1 / RP-Initiated Logout 1.0 §2 / #559 / #579");

            r.Target("GET /end_session → 確認の画面で「はい」 → 写した Cookie・ほかのセッションで GET /Manage/Index（利用者 = " + user.UserName + "）");

            await this.MeasureAsync(r, user, async (signedIn) =>
            {
                HttpResponseMessage res = await signedIn.EndSessionAsync();
                Assert.True((int)res.StatusCode == 200, "前提: id_token_hint の無い /end_session は確認の画面を返すこと（HTTP " + (int)res.StatusCode + "）");

                HttpResponseMessage confirmed = await signedIn.ConfirmEndSessionAsync(await res.Content.ReadAsStringAsync(), true);
                r.Observe("確認の画面で「はい」の状態コード", ((int)confirmed.StatusCode).ToString());
            });

            r.Done();
        }

        #endregion

        #region 部品

        /// <summary>
        /// サインインし、Cookie を写したクライアントと、別にサインインしたクライアントを作り、サインアウトの後に、写した Cookie が断られるまで待ち、別のセッションが残ることを確かめる。
        /// </summary>
        /// <param name="r">TestReport</param>
        /// <param name="user">使い捨ての利用者</param>
        /// <param name="signOut">サインインしたクライアントでサインアウトする</param>
        /// <returns>Task</returns>
        private async Task MeasureAsync(TestReport r, ThrowawayUser user, Func<IdPClient, Task> signOut)
        {
            using (IdPClient signedIn = user.Client())
            using (IdPClient copied = user.Client())
            using (IdPClient other = user.Client())
            {
                int interval = SignOutEndsSessionTests.IntervalSeconds(signedIn);
                r.Observe("SecurityStamp の確かめの間隔（秒）", interval.ToString(CultureInfo.InvariantCulture));

                r.Step("(1) サインインし、その Cookie を別のクライアントへ写す。別のクライアントでも、別にサインインする");

                await signedIn.SignInAsync();
                copied.CopyCookiesFrom(signedIn);
                await other.SignInAsync();

                Assert.True(await copied.IsSessionAliveAsync(), "前提: 写した Cookie で /Manage/Index が開けること");
                Assert.True(await other.IsSessionAliveAsync(), "前提: 別にサインインしたセッションで /Manage/Index が開けること");

                r.Step("(2) サインインしたクライアントでサインアウトする");

                await signOut(signedIn);

                r.Verify("サインアウトしたクライアントは、サインインした状態でない", !await signedIn.IsSessionAliveAsync(),
                    "サインインの画面へ", "サインインの画面へ");

                r.Step("(3) 写した Cookie が断られるまで待つ（上限 = 間隔 + " + MarginSeconds + " 秒）");

                DateTime start = DateTime.UtcNow;
                DateTime deadline = start.AddSeconds(interval + MarginSeconds);

                bool copiedAlive = true;

                while (copiedAlive && DateTime.UtcNow < deadline)
                {
                    copiedAlive = await copied.IsSessionAliveAsync();
                    if (copiedAlive) await Task.Delay(1000);
                }

                r.Step("(4) 別にサインインしたセッションが、上限（間隔 + " + MarginSeconds + " 秒）までサインインしたままかを、1 秒ごとに見る");

                //  **#559 の作り（SecurityStamp を変える）なら、確かめの間隔のうちに断られる。**
                //  **間隔を過ぎた後に 1 回だけ見ると、#579 の直す前の版でも net48 版では通った**（理由は確かめていない）。上限まで見続ける。
                bool otherAlive = true;

                while (otherAlive && DateTime.UtcNow < deadline)
                {
                    otherAlive = await other.IsSessionAliveAsync();
                    if (otherAlive) await Task.Delay(1000);
                }

                r.Observe("断られるまでの秒数（上限まで待ったなら上限）",
                    ((int)(DateTime.UtcNow - start).TotalSeconds).ToString(CultureInfo.InvariantCulture));

                r.Verify("サインアウトの前に写した認証 Cookie は、サインインした状態として通らない", !copiedAlive,
                    "断られる", copiedAlive ? "**通ったまま（サーバの側でセッションが終わっていない）**" : "断られる");

                r.Verify("同じ利用者の、別にサインインしたセッションは終わらない（その端末のセッションだけを終える。#579）", otherAlive,
                    "サインインしたまま", otherAlive ? "サインインしたまま" : "**断られた（ほかの端末のセッションまで終えた）**");
            }
        }

        /// <summary>SecurityStamp の確かめの間隔（秒。読めなければ雛形の 10 秒）</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>秒</returns>
        private static int IntervalSeconds(IdPClient client)
        {
            int seconds;
            return int.TryParse(client.Config.Get("SecurityStampValidateIntervalFromSeconds"),
                NumberStyles.Integer, CultureInfo.InvariantCulture, out seconds) && seconds >= 0 ? seconds : 10;
        }

        #endregion
    }
}
