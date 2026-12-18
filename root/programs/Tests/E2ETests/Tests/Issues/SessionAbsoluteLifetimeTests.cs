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
//* クラス名        ：SessionAbsoluteLifetimeTests
//* クラス日本語名  ：RT-568 サインインのセッションは、使い続けても、絶対の上限で終わる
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
    /// RT-568 サインインのセッションは、使い続けても、管理画面でサインインし直しても、絶対の上限で終わる（`AuthCookieAbsoluteExpiresFromHours`）。
    /// </summary>
    /// <remarks>
    /// **以前は、認証 Cookie がスライドで延び続け、使い続ける限りサインインしたままだった**（OWASP ASVS 5.0.0 7.3.2）。
    ///
    /// - **`-ShortLifetimes` の回だけ**（クラス名に `LifetimeTests` を含むので、ふだんの通しから外れる。既定は 720 時間）。
    ///   **`test.ps1 -ShortLifetimes` は上限を 0.01 時間（36 秒）にする**（`AbsoluteLifetimeSeconds` とそろえる）
    /// - **管理画面の再サインイン（資格情報を確かめない）では延びない**ことも測る（延びると、上限が操作のたびに延びる）
    /// - **使い捨ての利用者で回す**（`ThrowawayUser`）
    /// - **直す前は、上限を過ぎても、使い続けていれば通ったまま。**
    /// </remarks>
    public class SessionAbsoluteLifetimeTests : TargetTestBase
    {
        /// <summary>`test.ps1 -ShortLifetimes` の絶対の上限（秒。`AuthCookieAbsoluteExpiresFromHours` = 0.01）</summary>
        private const int AbsoluteLifetimeSeconds = 36;

        /// <summary>サインインしてから、管理画面でサインインし直すまで（秒）</summary>
        private const int ReSignInAfterSeconds = 12;

        /// <summary>上限に足す余裕（秒）。サインインし直した時刻から数え直すと、上限 + 12 秒で終わる。それより短くする</summary>
        private const int MarginSeconds = 8;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SessionAbsoluteLifetimeTests(ITestOutputHelper output) : base(output) { }

        /// <summary>測る対象 : -ShortLifetimes で起動したときだけ</summary>
        public static IEnumerable<object[]> ShortLifetimeTargets
        {
            get
            {
                if (Environment.GetEnvironmentVariable("MPAS_SHORT_LIFETIMES") == "true")
                {
                    yield return new object[] { TestEnv.CoreKey };
                    yield return new object[] { TestEnv.NetFxKey };
                }
            }
        }

        /// <summary>RT-568.5 サインインのセッションは、使い続けても、サインインし直しても、絶対の上限で終わる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(ShortLifetimeTargets))]
        public async Task RT568_5_セッションは使い続けても絶対の上限で終わる(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt568_");

            TestReport r = this.Report("RT-568.5",
                "サインインしたセッションは、1 秒ごとに使い続けても、途中で管理画面の操作でサインインし直しても、サインインから絶対の上限を過ぎると終わる",
                "**絶対の上限で、再認証を求める。** **以前は、認証 Cookie がスライドで延び続け、使い続ける限りサインインしたままだった。**"
                + "**管理画面の再サインインは資格情報を確かめない**ので、上限を延ばさない。",
                "OWASP ASVS 5.0.0 7.3.2 / #568");

            r.Target("GET /Manage/Index を 1 秒ごと・途中で POST /Manage/RemoveUnstructuredData（-ShortLifetimes。上限 "
                + AbsoluteLifetimeSeconds + " 秒）");

            using (IdPClient client = user.Client())
            {
                r.Step("(1) サインインする");

                await client.SignInAsync();
                DateTime signedInAt = DateTime.UtcNow;

                Assert.True(await client.IsSessionAliveAsync(), "前提: サインインしたセッションで /Manage/Index が開けること");

                r.Step("(2) 1 秒ごとに /Manage/Index を開き（スライドさせる）、"
                    + ReSignInAfterSeconds + " 秒後に管理画面の操作（非構造化データの削除）でサインインし直す");
                r.Step("(3) 断られるまで続ける（上限 = サインインから " + AbsoluteLifetimeSeconds + " + " + MarginSeconds + " 秒）");

                DateTime deadline = signedInAt.AddSeconds(AbsoluteLifetimeSeconds + MarginSeconds);
                bool reSignedIn = false;
                bool alive = true;

                while (alive && DateTime.UtcNow < deadline)
                {
                    if (!reSignedIn && signedInAt.AddSeconds(ReSignInAfterSeconds) <= DateTime.UtcNow)
                    {
                        string index = await client.GetStringAsync("/Manage/Index");
                        HttpResponseMessage removed = await client.PostFormAsync("/Manage/RemoveUnstructuredData",
                            new Dictionary<string, string>() { { "__RequestVerificationToken", Html.Antiforgery(index) } });

                        Assert.True((removed.Headers.Location?.ToString() ?? "").Contains("RemoveUnstructuredDataSuccess"),
                            "前提: 管理画面の操作でサインインし直せること（HTTP " + (int)removed.StatusCode + "）");

                        reSignedIn = true;
                    }

                    alive = await client.IsSessionAliveAsync();
                    if (alive) await Task.Delay(1000);
                }

                double elapsed = (DateTime.UtcNow - signedInAt).TotalSeconds;

                r.Observe("サインインから断られるまでの秒数（上限まで待ったなら上限）",
                    ((int)elapsed).ToString(CultureInfo.InvariantCulture));

                r.Verify("途中で、管理画面の操作でサインインし直した（前提）", reSignedIn, "し直した", reSignedIn ? "し直した" : "**し直す前に断られた**");

                r.Verify("使い続けていても、サインインから絶対の上限を過ぎると断られる（サインインし直しても延びない）", !alive,
                    "断られる（" + AbsoluteLifetimeSeconds + " + " + MarginSeconds + " 秒のうちに）",
                    alive ? "**通ったまま（上限が無いか、延びた）**" : "断られる");
            }

            r.Done();
        }
    }
}
