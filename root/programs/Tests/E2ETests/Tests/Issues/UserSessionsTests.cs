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
//* クラス名        ：UserSessionsTests
//* クラス日本語名  ：RT-579 サインインしているセッションを一覧し、個々に終える
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/21  玄人 幸道         新規（#579）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-579 サインインしているセッションを、利用者（`/Manage/Sessions`）と管理者（`/UsersAdmin/Details`）が一覧し、個々に終える。
    /// </summary>
    /// <remarks>
    /// **以前は、セッションをサーバの側で記録しておらず、利用者も管理者も、どの端末でサインインしているかを見られず、1 つだけを終えることもできなかった**（OWASP ASVS 5.0.0 7.5.2・7.4.5。#579）。
    /// **いまはサインインのたびに記録（`UserSessions`）を作り、要求のたびに記録が在るかを確かめる**ので、記録を消すと、その端末のセッションは次の要求で断られる。
    ///
    /// - **使い捨ての利用者で回す**（`ThrowawayUser`）
    /// - **1 つを終えても、SecurityStamp は変えない**（ほかの端末のセッションは残る）。**ほかのすべてを終えるのは SecurityStamp を変える**（確かめの間隔のうちに終わる）
    /// - **直す前は、画面が無い**（404）
    /// </remarks>
    public class UserSessionsTests : TargetTestBase
    {
        /// <summary>確かめの間隔に足す余裕（秒）</summary>
        private const int MarginSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UserSessionsTests(ITestOutputHelper output) : base(output) { }

        #region RT-579.1

        /// <summary>RT-579.1 利用者が一覧から、ほかの端末のセッションを 1 つ終える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT579_1_利用者が一覧からほかの端末のセッションを終える(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt579_");

            TestReport r = this.Report("RT-579.1",
                "利用者が 2 つのブラウザでサインインすると、/Manage/Sessions に 2 件（うち 1 件が「このセッション」）が出て、もう 1 件を終えると、そのブラウザのセッションだけが終わる",
                "**利用者が、どの端末でサインインしているかを見て、個々に終えられる**。**記録を消すので、そのブラウザのチケットは次の要求で断られる**。"
                + "**SecurityStamp は変えないので、いまのセッションは残る**。",
                "OWASP ASVS 5.0.0 7.5.2 / #579");

            r.Target("GET /Manage/Sessions → POST /Manage/EndSession（利用者 = 使い捨て）");

            using (IdPClient first = user.Client())
            using (IdPClient second = user.Client())
            {
                r.Step("(1) 2 つのブラウザでサインインする");

                await first.SignInAsync();
                await second.SignInAsync();

                Assert.True(await second.IsSessionAliveAsync(), "前提: 2 つ目のブラウザで /Manage/Index が開けること");

                r.Step("(2) 1 つ目のブラウザで一覧を開く");

                string list = await first.GetStringAsync("/Manage/Sessions");
                List<KeyValuePair<string, bool>> rows = UserSessionsTests.Rows(list);

                r.Verify("一覧に 2 件が出る", rows.Count == 2, "2 件", rows.Count + " 件");
                r.Verify("うち 1 件が「このセッション」", rows.Count(x => x.Value) == 1,
                    "1 件", rows.Count(x => x.Value) + " 件");

                //  **パスワードの欄で Enter を押すと、form の最初の送信ボタンが押される**（暗黙の送信）。先頭の行の「終了する」が押されないよう、最初の送信ボタンは押せないものにしてある。
                //  レイアウトにもサインアウトの form が在るので、一覧の form の中で見る。
                int table = list.IndexOf("id=\"sessions\"", StringComparison.Ordinal);
                int form = (table < 0) ? -1 : list.LastIndexOf("<form", table, StringComparison.Ordinal);
                Match firstButton = (form < 0) ? Match.Empty : Regex.Match(list.Substring(form), "<button[^>]*type=\"submit\"[^>]*>");
                r.Verify("form の最初の送信ボタンは押せない（パスワードの欄で Enter を押しても、どのセッションも終えない）",
                    firstButton.Success && firstButton.Value.Contains("disabled"),
                    "disabled の送信ボタン", firstButton.Success ? firstButton.Value : "（送信ボタンが無い）");

                string other = rows.Where(x => !x.Value).Select(x => x.Key).FirstOrDefault();
                Assert.False(string.IsNullOrEmpty(other), "前提: いまのセッションでない行が在ること");

                r.Step("(3) もう 1 件を終える");

                HttpResponseMessage ended = await first.PostFormAsync("/Manage/EndSession",
                    new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(list) },
                        { "handle", other },
                        { "password", first.Config.Get("TestUserPWD") }
                    });

                string location = ended.Headers.Location?.ToString() ?? "";
                r.Verify("一覧へ戻り、終えたことを知らせる", location.Contains("EndSessionSuccess"),
                    "Message=EndSessionSuccess へのリダイレクト",
                    "HTTP " + (int)ended.StatusCode + " → " + (string.IsNullOrEmpty(location) ? "（無し）" : location));

                r.Verify("2 つ目のブラウザのセッションは、次の要求で断られる", !await second.IsSessionAliveAsync(),
                    "断られる", "断られる");

                r.Verify("1 つ目のブラウザ（いまのセッション）は、サインインしたまま", await first.IsSessionAliveAsync(),
                    "サインインしたまま", "サインインしたまま");

                List<KeyValuePair<string, bool>> after = UserSessionsTests.Rows(await first.GetStringAsync("/Manage/Sessions"));
                r.Verify("一覧は、いまのセッションの 1 件になる", after.Count == 1 && after[0].Value,
                    "1 件（このセッション）", after.Count + " 件");
            }

            r.Done();
        }

        #endregion

        #region RT-579.2

        /// <summary>RT-579.2 利用者が「ほかのすべてのセッションを終了する」を送る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT579_2_利用者がほかのすべてのセッションを終える(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt579_");

            TestReport r = this.Report("RT-579.2",
                "利用者が /Manage/Sessions で「ほかのすべてのセッションを終了する」を送ると、ほかのブラウザのセッションが確かめの間隔のうちに終わり、いまのセッションは残る",
                "**乗っ取られたと思ったときに、利用者が自分で、ほかのすべての端末を締め出せる**。"
                + "**SecurityStamp を変え、いまのセッションだけをサインインし直す**（管理者の `EndSessions` と同じ仕組み）。",
                "OWASP ASVS 5.0.0 7.4.5 / #579");

            r.Target("POST /Manage/EndOtherSessions（利用者 = 使い捨て）");

            using (IdPClient first = user.Client())
            using (IdPClient second = user.Client())
            {
                int interval = UserSessionsTests.IntervalSeconds(first);
                r.Observe("SecurityStamp の確かめの間隔（秒）", interval.ToString(CultureInfo.InvariantCulture));

                r.Step("(1) 2 つのブラウザでサインインする");

                await first.SignInAsync();
                await second.SignInAsync();

                Assert.True(await second.IsSessionAliveAsync(), "前提: 2 つ目のブラウザで /Manage/Index が開けること");

                r.Step("(2) 1 つ目のブラウザで「ほかのすべてのセッションを終了する」を送る");

                string list = await first.GetStringAsync("/Manage/Sessions");
                HttpResponseMessage ended = await first.PostFormAsync("/Manage/EndOtherSessions",
                    new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(list) },
                        { "password", first.Config.Get("TestUserPWD") }
                    });

                string location = ended.Headers.Location?.ToString() ?? "";
                r.Verify("一覧へ戻り、終えたことを知らせる", location.Contains("EndOtherSessionsSuccess"),
                    "Message=EndOtherSessionsSuccess へのリダイレクト",
                    "HTTP " + (int)ended.StatusCode + " → " + (string.IsNullOrEmpty(location) ? "（無し）" : location));

                r.Step("(3) 2 つ目のブラウザのセッションが断られるまで待つ（上限 = 間隔 + " + MarginSeconds + " 秒）");

                DateTime start = DateTime.UtcNow;
                DateTime deadline = start.AddSeconds(interval + MarginSeconds);
                bool secondAlive = true;

                while (secondAlive && DateTime.UtcNow < deadline)
                {
                    secondAlive = await second.IsSessionAliveAsync();
                    if (secondAlive) await Task.Delay(1000);
                }

                r.Observe("断られるまでの秒数（上限まで待ったなら上限）",
                    ((int)(DateTime.UtcNow - start).TotalSeconds).ToString(CultureInfo.InvariantCulture));

                r.Verify("2 つ目のブラウザのセッションは終わる", !secondAlive,
                    "断られる", secondAlive ? "**通ったまま**" : "断られる");

                //  **間隔を過ぎてから見る**（サインインし直しで SecurityStamp を引き継げていなければ、間隔のうちに断られる）。
                DateTime settled = start.AddSeconds(interval + 2);
                if (DateTime.UtcNow < settled) await Task.Delay(settled - DateTime.UtcNow);

                r.Verify("1 つ目のブラウザ（いまのセッション）は、サインインしたまま", await first.IsSessionAliveAsync(),
                    "サインインしたまま", "**断られた**");
            }

            r.Done();
        }

        #endregion

        #region RT-579.3

        /// <summary>RT-579.3 管理者が、利用者のセッションを 1 つ終える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT579_3_管理者が利用者のセッションを1つ終える(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt579_");

            TestReport r = this.Report("RT-579.3",
                "管理者が利用者の詳細の画面で、その利用者のセッションの一覧（2 件）から 1 件を終えると、そのブラウザのセッションだけが終わる",
                "**管理者が、利用者の端末ごとのセッションを見て、個々に終えられる**（すべてを終えるのは `RT-568.4`）。**SecurityStamp は変えない**。",
                "OWASP ASVS 5.0.0 7.4.5 / #579");

            r.Target("GET /UsersAdmin/Details/{id} → POST /UsersAdmin/EndSession/{id}（利用者 = 使い捨て）");

            using (IdPClient admin = this.ClientFor(targetKey))
            using (IdPClient first = user.Client())
            using (IdPClient second = user.Client())
            {
                r.Step("(1) 利用者が 2 つのブラウザでサインインする");

                await first.SignInAsync();
                await second.SignInAsync();

                r.Step("(2) 管理者が、利用者の詳細の画面を開く");

                await admin.SignInAsAdministratorAsync();
                string index = await UsersAdmin.SkipIfLockedDownAsync(admin);
                string id = UsersAdmin.FindId(index, user.UserName);
                Assert.False(string.IsNullOrEmpty(id), "前提: 一覧から利用者の id を引けること");

                string details = await admin.GetStringAsync("/UsersAdmin/Details/" + Uri.EscapeDataString(id));
                List<KeyValuePair<string, bool>> rows = UserSessionsTests.Rows(details);

                r.Verify("詳細の画面に、利用者のセッションが 2 件出る", rows.Count == 2, "2 件", rows.Count + " 件");

                //  **どちらの行がどのブラウザかは、画面からは決めない**（どちらを終えても、片方だけが終わることを見る）。
                string handle = rows.Select(x => x.Key).FirstOrDefault();
                Assert.False(string.IsNullOrEmpty(handle), "前提: 行が在ること");

                r.Step("(3) 1 件を終える");

                HttpResponseMessage ended = await admin.PostFormAsync("/UsersAdmin/EndSession/" + Uri.EscapeDataString(id),
                    new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(details) },
                        { "handle", handle }
                    });

                string location = ended.Headers.Location?.ToString() ?? "";
                r.Verify("一覧へ戻り、終えたことを知らせる", location.Contains("EndSessionSuccess"),
                    "Message=EndSessionSuccess へのリダイレクト",
                    "HTTP " + (int)ended.StatusCode + " → " + (string.IsNullOrEmpty(location) ? "（無し）" : location));

                bool firstAlive = await first.IsSessionAliveAsync();
                bool secondAlive = await second.IsSessionAliveAsync();

                r.Verify("利用者の 2 つのブラウザのうち、1 つだけが終わる", firstAlive != secondAlive,
                    "片方だけ断られる", "1 つ目 = " + (firstAlive ? "通る" : "断られる") + "・2 つ目 = " + (secondAlive ? "通る" : "断られる"));
            }

            r.Done();
        }

        #endregion

        #region RT-579.4

        /// <summary>RT-579.4 ほかの利用者のセッションの手がかりでは、終えられない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT579_4_ほかの利用者のセッションは終えられない(string targetKey)
        {
            await using ThrowawayUser victim = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt579_");
            await using ThrowawayUser attacker = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt579_");

            TestReport r = this.Report("RT-579.4",
                "利用者が /Manage/EndSession に、ほかの利用者のセッションの手がかりを送っても、その利用者のセッションは終わらない",
                "**手がかりは、送った利用者の記録の中だけで引く**（他人の資源に触れない）。",
                "OWASP ASVS 5.0.0 8.2.2 / #579");

            r.Target("POST /Manage/EndSession（他人の手がかり）");

            using (IdPClient v = victim.Client())
            using (IdPClient a = attacker.Client())
            {
                r.Step("(1) 2 人がサインインし、ほかの利用者の手がかりを、その利用者の一覧から取る");

                await v.SignInAsync();
                await a.SignInAsync();

                string handle = UserSessionsTests.Rows(await v.GetStringAsync("/Manage/Sessions")).Select(x => x.Key).FirstOrDefault();
                Assert.False(string.IsNullOrEmpty(handle), "前提: ほかの利用者の一覧に行が在ること");

                r.Step("(2) 自分の一覧の form で、ほかの利用者の手がかりを送る");

                string list = await a.GetStringAsync("/Manage/Sessions");
                HttpResponseMessage res = await a.PostFormAsync("/Manage/EndSession",
                    new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(list) },
                        { "handle", handle },
                        { "password", a.Config.Get("TestUserPWD") }
                    });
                r.Observe("/Manage/EndSession の状態コード", ((int)res.StatusCode).ToString(CultureInfo.InvariantCulture));

                r.Verify("ほかの利用者のセッションは、サインインしたまま", await v.IsSessionAliveAsync(),
                    "サインインしたまま", "**断られた**");

                r.Verify("送った利用者のセッションも、サインインしたまま", await a.IsSessionAliveAsync(),
                    "サインインしたまま", "**断られた**");
            }

            r.Done();
        }

        #endregion

        #region RT-579.5

        /// <summary>RT-579.5 今のパスワードを確かめられなければ、終えない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT579_5_パスワードを確かめられなければ終えない(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt579_");

            TestReport r = this.Report("RT-579.5",
                "利用者が /Manage/EndSession・/Manage/EndOtherSessions を、誤ったパスワードで送っても、ほかのブラウザのセッションは終わらない",
                "**セッションを終える前に、少なくとも 1 つの要素で認証し直させる**（盗んだセッションで、正規の利用者の端末を締め出させない）。",
                "OWASP ASVS 5.0.0 7.5.2 / #579");

            r.Target("POST /Manage/EndSession・/Manage/EndOtherSessions（誤ったパスワード）");

            using (IdPClient first = user.Client())
            using (IdPClient second = user.Client())
            {
                int interval = UserSessionsTests.IntervalSeconds(first);

                r.Step("(1) 2 つのブラウザでサインインする");

                await first.SignInAsync();
                await second.SignInAsync();

                string list = await first.GetStringAsync("/Manage/Sessions");
                string other = UserSessionsTests.Rows(list).Where(x => !x.Value).Select(x => x.Key).FirstOrDefault();
                Assert.False(string.IsNullOrEmpty(other), "前提: いまのセッションでない行が在ること");

                r.Step("(2) 誤ったパスワードで、もう 1 件を終える・ほかのすべてを終える");

                DateTime start = DateTime.UtcNow;

                foreach (KeyValuePair<string, Dictionary<string, string>> post in new KeyValuePair<string, Dictionary<string, string>>[]
                {
                    new KeyValuePair<string, Dictionary<string, string>>("/Manage/EndSession", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(list) }, { "handle", other }, { "password", "wrong-" + Guid.NewGuid().ToString("N") }
                    }),
                    new KeyValuePair<string, Dictionary<string, string>>("/Manage/EndOtherSessions", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(list) }, { "password", "wrong-" + Guid.NewGuid().ToString("N") }
                    })
                })
                {
                    HttpResponseMessage res = await first.PostFormAsync(post.Key, post.Value);
                    string location = res.Headers.Location?.ToString() ?? "";
                    r.Verify(post.Key + " は、終えたことを知らせない", !location.Contains("Success"),
                        "画面を出し直す", "HTTP " + (int)res.StatusCode + " → " + (string.IsNullOrEmpty(location) ? "（無し）" : location));
                }

                r.Step("(3) SecurityStamp の確かめの間隔を過ぎてから、2 つ目のブラウザを見る");

                DateTime settled = start.AddSeconds(interval + 2);
                if (DateTime.UtcNow < settled) await Task.Delay(settled - DateTime.UtcNow);

                r.Verify("2 つ目のブラウザのセッションは、サインインしたまま", await second.IsSessionAliveAsync(),
                    "サインインしたまま", "**断られた**");
            }

            r.Done();
        }

        #endregion

        #region RT-579.7

        /// <summary>RT-579.7 サインアウトせずにサインインし直すと、そのブラウザの前の記録は消える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT579_7_サインインし直すと前の記録は消える(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt579_");

            TestReport r = this.Report("RT-579.7",
                "1 つ目のブラウザでサインアウトせずにサインインし直しても、/Manage/Sessions には、2 つのブラウザの 2 件だけが出る",
                "**Cookie は上書きされ、前の記録はもう使われない**ので、一覧に残さず、同時に持てる数にも数えない。"
                + "**以前は、使えない記録が掃除の期限（サインインから絶対の上限 + 1 日）まで一覧に残った**（別のモデルのレビューで見つかった）。",
                "OWASP ASVS 5.0.0 7.5.2 / #579");

            r.Target("POST /Account/Login（サインインしたまま）→ GET /Manage/Sessions（利用者 = 使い捨て）");

            using (IdPClient first = user.Client())
            using (IdPClient second = user.Client())
            {
                r.Step("(1) 2 つのブラウザでサインインし、1 つ目のブラウザでサインアウトせずにサインインし直す");

                await first.SignInAsync();
                await second.SignInAsync();
                await first.SignInAsync(force: true);

                Assert.True(await first.IsSessionAliveAsync(), "前提: サインインし直したブラウザで /Manage/Index が開けること");

                r.Step("(2) 2 つ目のブラウザで一覧を開く");

                List<KeyValuePair<string, bool>> rows = UserSessionsTests.Rows(await second.GetStringAsync("/Manage/Sessions"));

                r.Verify("一覧は 2 件（サインインし直す前の記録は出ない）", rows.Count == 2, "2 件", rows.Count + " 件");
            }

            r.Done();
        }

        #endregion

        #region 部品

        /// <summary>一覧の行（手がかりと、いまのセッションか）を読む</summary>
        /// <param name="body">HTML</param>
        /// <returns>行</returns>
        private static List<KeyValuePair<string, bool>> Rows(string body)
        {
            List<KeyValuePair<string, bool>> rows = new List<KeyValuePair<string, bool>>();

            foreach (Match m in Regex.Matches(body ?? "", "<tr data-session=\"([^\"]+)\"(?: data-current=\"(true|false)\")?"))
            {
                rows.Add(new KeyValuePair<string, bool>(m.Groups[1].Value, m.Groups[2].Value == "true"));
            }

            return rows;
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
