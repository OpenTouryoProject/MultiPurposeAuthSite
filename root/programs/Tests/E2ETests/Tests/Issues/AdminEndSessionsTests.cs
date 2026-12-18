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
//* クラス名        ：AdminEndSessionsTests
//* クラス日本語名  ：RT-568 管理者が、利用者のすべてのセッションを終える
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規（#568）
//**********************************************************************************

using System;
using System.Collections.Generic;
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
    /// RT-568 管理者が、利用者のすべてのセッションを終える（`POST /UsersAdmin/EndSessions`）。
    /// </summary>
    /// <remarks>
    /// **以前は、管理者が乗っ取られた利用者のセッションを止める手段が無かった**（OWASP ASVS 5.0.0 7.4.5）。
    /// **SecurityStamp を変え、確かめ（`SecurityStampValidator`）の間隔のうちに、その利用者のすべてのセッションを終える**（#559 のサインアウトと同じ仕組み）。
    ///
    /// - **使い捨ての利用者で回す**（`ThrowawayUser`）
    /// - **直す前は、口が無い**（404）
    /// </remarks>
    public class AdminEndSessionsTests : TargetTestBase
    {
        /// <summary>確かめの間隔に足す余裕（秒）</summary>
        private const int MarginSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AdminEndSessionsTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-568.4 管理者が、利用者のすべてのセッションを終える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT568_4_管理者が利用者のすべてのセッションを終える(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt568_");

            TestReport r = this.Report("RT-568.4",
                "管理者が利用者の詳細の画面で「すべてのセッションを終了する」を送ると、その利用者の 2 つのブラウザのセッションが、確かめの間隔のうちに終わる",
                "**管理者が、乗っ取られた利用者のセッションを止められる。** **以前は手段が無かった**（パスワードを変えさせるしかなかった）。"
                + "**SecurityStamp を変え、確かめの間隔のうちに古いチケットを断る**（#559 のサインアウトと同じ仕組み）。",
                "OWASP ASVS 5.0.0 7.4.5 / #568");

            r.Target("POST /UsersAdmin/EndSessions/{id}（利用者 = 使い捨て）");

            using (IdPClient admin = this.ClientFor(targetKey))
            using (IdPClient first = user.Client())
            using (IdPClient second = user.Client())
            {
                int interval = AdminEndSessionsTests.IntervalSeconds(admin);
                r.Observe("SecurityStamp の確かめの間隔（秒）", interval.ToString(CultureInfo.InvariantCulture));

                r.Step("(1) 利用者が 2 つのブラウザでサインインする");

                await first.SignInAsync();
                await second.SignInAsync();

                Assert.True(await first.IsSessionAliveAsync(), "前提: 1 つ目のブラウザで /Manage/Index が開けること");
                Assert.True(await second.IsSessionAliveAsync(), "前提: 2 つ目のブラウザで /Manage/Index が開けること");

                r.Step("(2) 管理者が、利用者の詳細の画面から「すべてのセッションを終了する」を送る");

                await admin.SignInAsAdministratorAsync();
                string index = await UsersAdmin.SkipIfLockedDownAsync(admin);
                string id = UsersAdmin.FindId(index, user.UserName);
                Assert.False(string.IsNullOrEmpty(id), "前提: 一覧から利用者の id を引けること");

                string details = await admin.GetStringAsync("/UsersAdmin/Details/" + Uri.EscapeDataString(id));

                r.Verify("詳細の画面に、すべてのセッションを終える form が在る",
                    (details ?? "").Contains("/UsersAdmin/EndSessions/"),
                    "在る", (details ?? "").Contains("/UsersAdmin/EndSessions/") ? "在る" : "**無い**");

                HttpResponseMessage ended = await admin.PostFormAsync("/UsersAdmin/EndSessions/" + Uri.EscapeDataString(id),
                    new Dictionary<string, string>() { { "__RequestVerificationToken", Html.Antiforgery(details) } });

                string location = ended.Headers.Location?.ToString() ?? "";

                r.Verify("一覧へ戻り、終えたことを知らせる", location.Contains("EndSessionsSuccess"),
                    "Message=EndSessionsSuccess へのリダイレクト",
                    "HTTP " + (int)ended.StatusCode + " → " + (string.IsNullOrEmpty(location) ? "（無し）" : location));

                r.Step("(3) 利用者の 2 つのセッションが断られるまで待つ（上限 = 間隔 + " + MarginSeconds + " 秒）");

                DateTime start = DateTime.UtcNow;
                DateTime deadline = start.AddSeconds(interval + MarginSeconds);

                bool firstAlive = true;
                bool secondAlive = true;

                while ((firstAlive || secondAlive) && DateTime.UtcNow < deadline)
                {
                    if (firstAlive) firstAlive = await first.IsSessionAliveAsync();
                    if (secondAlive) secondAlive = await second.IsSessionAliveAsync();
                    if (firstAlive || secondAlive) await Task.Delay(1000);
                }

                r.Observe("断られるまでの秒数（上限まで待ったなら上限）",
                    ((int)(DateTime.UtcNow - start).TotalSeconds).ToString(CultureInfo.InvariantCulture));

                r.Verify("1 つ目のブラウザのセッションは終わる", !firstAlive,
                    "断られる", firstAlive ? "**通ったまま**" : "断られる");

                r.Verify("2 つ目のブラウザのセッションも終わる", !secondAlive,
                    "断られる", secondAlive ? "**通ったまま**" : "断られる");

                r.Note("**発行済みのトークン（access_token・refresh_token）は止めない**（セッションとは別。失効は `/revoke`）。");
            }

            r.Done();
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
    }
}
