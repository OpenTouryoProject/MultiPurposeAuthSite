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
//* クラス名        ：AuthFactorChangeTests
//* クラス日本語名  ：RT-568 認証の要素を足す・消すときは、今のパスワードを確かめ、ほかのセッションを終える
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
    /// RT-568 認証の要素を足す・消すときは、今のパスワードを確かめ、ほかのセッションを終える。
    /// </summary>
    /// <remarks>
    /// **以前は、2FA の有効化とパスキーの削除を、セッションだけで行えた**（OWASP ASVS 5.0.0 7.5.1）。
    /// **パスキーの登録・削除では SecurityStamp が変わらず、ほかのセッションが残っていた**（7.4.3。パスワード・認証アプリの変更では変わる）。
    ///
    /// - **パスキーの登録は測っていない**（認証器が要る。E2E では作れない）。削除と同じく SecurityStamp を変える
    /// - **パスキーは、種データの利用者（`TestEnv.WebAuthnUserName`）だけが持つ**ので、RT-568.3 はその利用者で回し、
    ///   その利用者を使うほかのクラスと同じ組（`WebAuthnUserCollection`）にして、並列に走らせない（ほかのセッションを切るため）
    /// - **直す前は、誤ったパスワードでも 2FA が有効になり、パスキーが消え、消してもほかのセッションが残った。**
    /// </remarks>
    [Collection(ManageWebAuthnTests.WebAuthnUserCollection)]
    public class AuthFactorChangeTests : TargetTestBase
    {
        /// <summary>確かめの間隔に足す余裕（秒）</summary>
        private const int MarginSeconds = 30;

        /// <summary>2FA を無効にする form（有効になっていれば出る）</summary>
        private static readonly Regex DisableTwoFactorForm = new Regex(
            "action=\"[^\"]*/Manage/DisableTwoFactorAuthentication\"", RegexOptions.IgnoreCase);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AuthFactorChangeTests(ITestOutputHelper output) : base(output) { }

        #region RT-568.2

        /// <summary>RT-568.2 2FA の有効化は、今のパスワードを確かめる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT568_2_2FAの有効化は今のパスワードを確かめる(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt568_");

            TestReport r = this.Report("RT-568.2",
                "2FA の有効化（/Manage/EnableTwoFactorAuthentication）は、誤ったパスワードでは有効にならず、今のパスワードで有効になる",
                "**認証に関わる属性を替える前に、再認証を求める。** **以前はセッションだけで有効にできた**ので、"
                + "乗っ取ったセッションで、攻撃者の手段の 2FA を足せた（無効化は #294 でパスワードを求めていた）。",
                "OWASP ASVS 5.0.0 7.5.1 / #568");

            r.Target("POST /Manage/EnableTwoFactorAuthentication（利用者 = " + user.UserName + "）");

            using (IdPClient client = user.Client())
            {
                await client.SignInAsync();

                r.Step("(1) 誤ったパスワードで、2FA を有効にする");

                HttpResponseMessage wrong = await AuthFactorChangeTests.EnableTwoFactorAsync(client, "wrong-" + Guid.NewGuid().ToString("N"));
                r.Observe("誤ったパスワードの状態コード", ((int)wrong.StatusCode).ToString(CultureInfo.InvariantCulture));

                bool enabledByWrong = await AuthFactorChangeTests.IsTwoFactorEnabledAsync(client);

                r.Verify("誤ったパスワードでは、2FA は有効にならない", !enabledByWrong,
                    "無効のまま", enabledByWrong ? "**有効になった**" : "無効のまま");

                r.Step("(2) 今のパスワードで、2FA を有効にする");

                await AuthFactorChangeTests.EnableTwoFactorAsync(client, client.Config.Get("TestUserPWD"));

                bool enabled = await AuthFactorChangeTests.IsTwoFactorEnabledAsync(client);

                r.Verify("今のパスワードでは、2FA が有効になる", enabled,
                    "有効", enabled ? "有効" : "**無効のまま**");
            }

            r.Done();
        }

        #endregion

        #region RT-568.3

        /// <summary>RT-568.3 パスキーの削除は、今のパスワードを確かめ、ほかのセッションを終える</summary>
        /// <param name="targetKey">core</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT568_3_パスキーの削除は今のパスワードを確かめほかのセッションを終える(string targetKey)
        {
            Skip.If(targetKey == TestEnv.NetFxKey, "net48 版には WebAuthn の口が無い（#137）。");

            string userName = TestEnv.WebAuthnUserName(targetKey);

            TestReport r = this.Report("RT-568.3",
                "パスキーの削除（/Manage/RemoveWebAuthnData）は、誤ったパスワードでは消えず、今のパスワードで消え、同じ利用者のほかのセッションが終わる",
                "**パスキーは、それだけでサインインできる要素**である。**以前はセッションだけで消せ（7.5.1）、"
                + "消しても SecurityStamp が変わらず、ほかのセッションが残っていた（7.4.3）**。",
                "OWASP ASVS 5.0.0 7.5.1 / OWASP ASVS 5.0.0 7.4.3 / #568");

            r.Target("POST /Manage/RemoveWebAuthnData（利用者 = 種データの WebAuthn の利用者）");

            using (IdPClient client = await this.SignedInClientAsync(targetKey, userName))
            using (IdPClient other = await this.SignedInClientAsync(targetKey, userName))
            {
                int interval = AuthFactorChangeTests.IntervalSeconds(client);
                r.Observe("SecurityStamp の確かめの間隔（秒）", interval.ToString(CultureInfo.InvariantCulture));

                List<string> before = await AuthFactorChangeTests.RemovePasskeysAsync(client, new List<string>(), null);
                Assert.True(1 <= before.Count, "前提: 種データの資格情報が 1 件以上あること");
                Assert.True(await other.IsSessionAliveAsync(), "前提: 別にサインインしたセッションで /Manage/Index が開けること");

                List<string> removing = before.Take(1).ToList();

                r.Step("(1) 誤ったパスワードで、パスキーを 1 つ消す");

                List<string> afterWrong = await AuthFactorChangeTests.RemovePasskeysAsync(
                    client, removing, "wrong-" + Guid.NewGuid().ToString("N"));

                r.Verify("誤ったパスワードでは、パスキーは消えない", afterWrong.Contains(removing[0]),
                    "残っている", afterWrong.Contains(removing[0]) ? "残っている" : "**消えた**");

                r.Step("(2) 今のパスワードで、同じパスキーを消す");

                List<string> after = await AuthFactorChangeTests.RemovePasskeysAsync(
                    client, removing, client.Config.Get("TestUserPWD"));

                r.Verify("今のパスワードでは、パスキーが消える", !after.Contains(removing[0]),
                    "消える", after.Contains(removing[0]) ? "**残っている**" : "消える");

                r.Verify("消したクライアントは、サインインしたまま（サインインし直す）", await client.IsSessionAliveAsync(),
                    "サインインしたまま", "サインインしたまま");

                r.Step("(3) 別にサインインしたセッションが断られるまで待つ（上限 = 間隔 + " + MarginSeconds + " 秒）");

                DateTime start = DateTime.UtcNow;
                DateTime deadline = start.AddSeconds(interval + MarginSeconds);

                bool otherAlive = true;

                while (otherAlive && DateTime.UtcNow < deadline)
                {
                    otherAlive = await other.IsSessionAliveAsync();
                    if (otherAlive) await Task.Delay(1000);
                }

                r.Observe("断られるまでの秒数（上限まで待ったなら上限）",
                    ((int)(DateTime.UtcNow - start).TotalSeconds).ToString(CultureInfo.InvariantCulture));

                r.Verify("同じ利用者の、別にサインインしたセッションは終わる", !otherAlive,
                    "断られる", otherAlive ? "**通ったまま（SecurityStamp が変わっていない）**" : "断られる");

                r.Note("**消したパスキーは、この利用者の次のサインインで、種データとして作り直される**（`TestCredentials`）。");
            }

            r.Done();
        }

        #endregion

        #region 部品

        /// <summary>管理画面から 2FA を有効にする</summary>
        /// <param name="client">サインインした IdPClient</param>
        /// <param name="password">送るパスワード</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> EnableTwoFactorAsync(IdPClient client, string password)
        {
            string index = await client.GetStringAsync("/Manage/Index");

            return await client.PostFormAsync("/Manage/EnableTwoFactorAuthentication", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(index) },
                { "password", password }
            });
        }

        /// <summary>管理画面で、2FA が有効か（無効にする form が出ているか）</summary>
        /// <param name="client">サインインした IdPClient</param>
        /// <returns>有効なら true</returns>
        private static async Task<bool> IsTwoFactorEnabledAsync(IdPClient client)
        {
            string index = await client.GetStringAsync("/Manage/Index");

            Assert.True((index ?? "").Contains("/Manage/EnableTwoFactorAuthentication")
                || AuthFactorChangeTests.DisableTwoFactorForm.IsMatch(index ?? ""),
                "前提: 管理画面に 2FA の有効・無効の欄が出ること（CanEdit2FA / EnableEditingOfUserAttribute）");

            return AuthFactorChangeTests.DisableTwoFactorForm.IsMatch(index ?? "");
        }

        /// <summary>パスキーを消し（消さなければ一覧を開くだけ）、残った一覧を返す</summary>
        /// <param name="client">サインインした IdPClient</param>
        /// <param name="publicKeys">消す PublicKeyId</param>
        /// <param name="password">送るパスワード（null なら送らない）</param>
        /// <returns>残った PublicKeyId</returns>
        private static async Task<List<string>> RemovePasskeysAsync(IdPClient client, List<string> publicKeys, string password)
        {
            string index = await client.GetStringAsync("/Manage/Index");

            List<KeyValuePair<string, string>> form = new List<KeyValuePair<string, string>>()
            {
                new KeyValuePair<string, string>("__RequestVerificationToken", Html.Antiforgery(index))
            };

            foreach (string key in publicKeys)
            {
                form.Add(new KeyValuePair<string, string>("publicKeys", key));
            }

            if (password != null)
            {
                form.Add(new KeyValuePair<string, string>("password", password));
            }

            HttpResponseMessage res = await client.PostFormAsync("/Manage/RemoveWebAuthnData", form);
            string html = await res.Content.ReadAsStringAsync();

            return Regex.Matches(html ?? "", "name=\"publicKeys\"[^>]*value=\"(?<value>[^\"]*)\"")
                .Cast<Match>().Select(m => m.Groups["value"].Value).ToList();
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
