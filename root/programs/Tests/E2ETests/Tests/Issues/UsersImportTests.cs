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
//* クラス名        ：UsersImportTests
//* クラス日本語名  ：RT-640.1〜.4 利用者の一括取り込み（両版のサイト）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#640）
//*  2026/12/31  玄人 幸道         取り込みの部品を、上流から下流までの通しのテスト（HybridIdpLdapTests）から使えるようにした（#641）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Container;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-640.1〜.4 **管理画面の [一括取り込み]（`/UsersAdmin/Import`）で、ID 連携の上流の利用者を、下流に事前に登録する**（#640）。
    /// </summary>
    /// <remarks>
    /// **以前は、管理画面で 1 人ずつ、パスワードも入れて作るしかなかった**（#633 の `create_users=false` の上流は、事前に登録した利用者にだけ結び付く）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | `RT-640.1` | 通った行だけを作る（ロールは空なら User、パスワードは無し）。読めない行・管理のロール・一覧の中の重なりは作らない。既に在る利用者（利用者名か、大文字小文字だけ違うメアドが一致）は飛ばして変えない。取り込み直しても、何も作らない |
    /// | `RT-640.2` | SystemAdmin でない利用者は、画面を開けず、送っても作らない |
    /// | `RT-640.3` | 行の数が上限（既定 1000）を超えたら、何も作らない |
    /// | `RT-640.4` | 上流からの ID 連携で、取り込んだ利用者（上流と違う利用者名・同じメアド）に結び付き、新しい利用者を作らない |
    ///
    /// **一覧の読み方と行ごとの確かめの細かい場合は、単体テスト（`UserImportTests`）で測る。**
    /// </remarks>
    public class UsersImportTests : TargetTestBase
    {
        /// <summary>テストの利用者のメアドのドメイン</summary>
        private const string Domain = "e2e640.example";

        /// <summary>結果の行（`data-line`・`data-created`）</summary>
        private static readonly Regex ResultRow = new Regex(
            "<tr data-line=\"(?<line>\\d+)\" data-created=\"(?<created>true|false)\">\\s*"
            + "<td>[^<]*</td>\\s*<td>(?<name>[^<]*)</td>\\s*<td>[^<]*</td>\\s*<td>(?<outcome>[^<]*)</td>",
            RegexOptions.Compiled | RegexOptions.Singleline);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UsersImportTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-640.1 通った行だけを作り、既に在る利用者は飛ばし、取り込み直しても変わらない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64001_一括取り込みは通った行だけを作り既に在る利用者を飛ばす(string targetKey)
        {
            TestReport r = this.Report("RT-640.1",
                "利用者の一括取り込みは、通った行だけを（メアドを確認済み・パスワード無しで）作り、既に在る利用者は飛ばして変えず、取り込み直しても何も作らない",
                "**ID 連携の上流の利用者を、下流に事前に登録する**（#633 の create_users=false の上流は、事前に登録した利用者にだけ結び付く）。"
                + "**行ごとに確かめ、読めない行・管理のロール（一覧の書き違いで管理者を増やさない）・一覧の中の重なりは作らない。**"
                + "**既に在る利用者は変えない**ので、同じ一覧を何度取り込んでも結果は変わらない（#640）。",
                "設計：UserImport の remarks / #640");

            string tag = Guid.NewGuid().ToString("N").Substring(0, 8);
            string alice = "e2e640a" + tag;
            string bob = "e2e640b" + tag;
            string dup = "e2e640d" + tag;
            string admin = "e2e640m" + tag;
            string fresh = "e2e640f" + tag;
            string[] all = new[] { alice, bob, dup, admin, fresh };

            await using (ThrowawayUser existing = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6401_"))
            using (IdPClient client = this.Client(targetKey))
            {
                await client.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(client);

                r.Target("POST /UsersAdmin/Import（管理者。使い捨ての既存の利用者 " + existing.UserName + "）");

                string text =
                    "UserName,Email,Roles\n" +
                    alice + "," + alice + "@" + Domain + "\n" +                 // 2: 作る（ロールは User）
                    bob + "," + bob + "@" + Domain + ",User\n" +                // 3: 作る
                    "bad@" + tag + ",x" + tag + "@" + Domain + "\n" +           // 4: 利用者名に @
                    admin + "," + admin + "@" + Domain + ",User;Admin\n" +      // 5: 管理のロール
                    dup + "," + dup + "1@" + Domain + "\n" +                    // 6: 一覧の中の重なり
                    dup + "," + dup + "2@" + Domain + "\n" +                    // 7: 一覧の中の重なり
                    existing.UserName + ",other" + tag + "@" + Domain + "\n" +   // 8: 既に在る（利用者名）
                    fresh + "," + existing.Email.ToUpperInvariant() + "\n";      // 9: 既に在る（メアド。大文字小文字だけ違う）

                try
                {
                    r.Step("(1) 一覧を取り込む");

                    Dictionary<int, (bool Created, string Outcome)> results = await UsersImportTests.ImportAsync(client, text);

                    r.VerifyEqual("結果の行の数（見出しを除く）", "8", results.Count.ToString());
                    r.VerifyEqual("作った行", "2 3", string.Join(" ", results.Where(x => x.Value.Created).Select(x => x.Key)));

                    string index = await (await UsersAdmin.IndexAsync(client)).Content.ReadAsStringAsync();

                    r.Verify("通った行の利用者が在る", UsersAdmin.FindId(index, alice) != null && UsersAdmin.FindId(index, bob) != null,
                        alice + "・" + bob + " が在る", (UsersAdmin.FindId(index, alice) != null) + "・" + (UsersAdmin.FindId(index, bob) != null));
                    r.VerifyEqual("メアドは一覧のとおり", alice + "@" + Domain, UsersAdmin.FindEmail(index, alice));
                    r.Verify("管理のロールの行・一覧の中で重なる行の利用者は作らない",
                        UsersAdmin.FindId(index, admin) == null && UsersAdmin.FindId(index, dup) == null,
                        "作らない", (UsersAdmin.FindId(index, admin) == null) + "・" + (UsersAdmin.FindId(index, dup) == null));
                    r.VerifyEqual("既に在る利用者のメアドは変えない", existing.Email, UsersAdmin.FindEmail(index, existing.UserName));
                    r.Verify("既に在るメアドの行（利用者名は新しい）は作らない", UsersAdmin.FindId(index, fresh) == null
                        && results.ContainsKey(9) && results[9].Outcome == results[8].Outcome,
                        "作らず、行 8 と同じ結果", (UsersAdmin.FindId(index, fresh) == null ? "作らない" : "**作った**")
                        + "・" + (results.ContainsKey(9) ? results[9].Outcome : "(無い)"));

                    r.Step("(2) 作った利用者のロールを見る（空の欄は User）");

                    string details = await (await client.GetAsync("/UsersAdmin/Details/" + UsersAdmin.FindId(index, alice))).Content.ReadAsStringAsync();
                    string roles = string.Join(" ", Regex.Matches(details, "<tr>\\s*<td>\\s*(\\w+)\\s*</td>\\s*</tr>").Cast<Match>().Select(m => m.Groups[1].Value));

                    r.VerifyEqual("ロールは User だけ", "User", roles);

                    r.Step("(3) 作った利用者は、パスワードでサインインできない（パスワードを持たない）");

                    using (IdPClient user = this.Client(targetKey))
                    {
                        HttpResponseMessage post = await AccountFlowTests.PostLoginAsync(
                            user, alice, TestEnv.Target(targetKey).Config.Get("TestUserPWD"));

                        r.Verify("サインインしない", post.StatusCode == HttpStatusCode.OK,
                            "HTTP 200（サインインの画面）", "HTTP " + (int)post.StatusCode);
                    }

                    r.Step("(4) 同じ一覧を取り込み直す");

                    Dictionary<int, (bool Created, string Outcome)> again = await UsersImportTests.ImportAsync(client, text);

                    r.VerifyEqual("何も作らない", "0", again.Count(x => x.Value.Created).ToString());
                    r.Verify("作った行は、既に在るとして飛ばす", again.ContainsKey(2) && again.ContainsKey(3)
                        && again[2].Outcome == again[8].Outcome,
                        "行 2・3 は行 8 と同じ結果", again.ContainsKey(2) ? again[2].Outcome : "(無い)");
                }
                finally
                {
                    foreach (string name in all)
                    {
                        try
                        {
                            await UsersAdmin.DeleteByUserNameAsync(client, name);
                        }
                        catch (Exception)
                        {
                            // **後片付けの失敗で、テストの結果を変えない**（名前は毎回違う）。
                        }
                    }
                }
            }

            r.Done();
        }

        /// <summary>RT-640.2 SystemAdmin でない利用者は、取り込めない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64002_SystemAdminでない利用者は一括取り込みを使えない(string targetKey)
        {
            TestReport r = this.Report("RT-640.2",
                "SystemAdmin でない利用者は、一括取り込みの画面を開けず、送っても利用者を作らない",
                "**認可は、ほかの管理画面と同じ**（EnableAdministrationOfUsersAndRoles と SystemAdmin。#640）。",
                "設計：UsersAdminController.Import の remarks / #640");

            string name = "e2e640n" + Guid.NewGuid().ToString("N").Substring(0, 8);

            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6402_"))
            {
                r.Target("GET・POST /UsersAdmin/Import（ロールが User の使い捨ての利用者 " + user.UserName + "）");

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await client.TrySignInAsync(user.UserName, TestEnv.Target(targetKey).Config.Get("TestUserPWD")),
                        "前提: 使い捨ての利用者でサインインできること");

                    r.Step("(1) 画面を開く");

                    HttpResponseMessage get = await client.GetAsync("/UsersAdmin/Import");
                    string body = await get.Content.ReadAsStringAsync();

                    r.Verify("取り込みの欄が出ない", !Html.HasField(body, "Text"),
                        "出ない（エラー画面）", Html.HasField(body, "Text") ? "**出た**" : "出ない");

                    r.Step("(2) 偽造防止のトークン（利用者の管理画面のもの）を付けて送る");

                    string manage = await (await client.GetAsync("/Manage/ChangePassword")).Content.ReadAsStringAsync();
                    string token = Html.Antiforgery(manage);

                    Assert.False(string.IsNullOrEmpty(token), "前提: 利用者の管理画面に偽造防止のトークンが在ること");

                    HttpResponseMessage post = await client.PostFormAsync("/UsersAdmin/Import", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", token },
                        { "Text", name + "," + name + "@" + Domain }
                    });
                    string posted = await post.Content.ReadAsStringAsync();

                    r.Verify("結果の表を出さない", !posted.Contains("import-results"),
                        "出さない", posted.Contains("import-results") ? "**出た**" : "出さない");
                }

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    string index = await UsersAdmin.SkipIfLockedDownAsync(admin);
                    bool created = UsersAdmin.FindId(index, name) != null;

                    if (created)
                    {
                        await UsersAdmin.DeleteByUserNameAsync(admin, name);
                    }

                    r.Verify("利用者を作らない", !created, "作らない", created ? "**作った**" : "作らない");
                }
            }

            r.Done();
        }

        /// <summary>RT-640.3 行の数が上限を超えたら、何も作らない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64003_行の数が上限を超えたら何も作らない(string targetKey)
        {
            TestReport r = this.Report("RT-640.3",
                "利用者の一括取り込みで、行の数が上限（UsersImportMaxRows。既定 1000）を超えたら、どの行も作らない",
                "**1 つの要求で作る利用者の数を抑え、操作の誤りの影響を限る**（#640）。**途中まで作ることもしない。**",
                "設計：Config.UsersImportMaxRows の remarks / #640");

            string tag = Guid.NewGuid().ToString("N").Substring(0, 8);
            string first = "e2e640l" + tag + "x0";

            using (IdPClient client = this.Client(targetKey))
            {
                await client.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(client);

                r.Target("POST /UsersAdmin/Import（管理者。1001 行。上限は雛形の既定 1000）");

                StringBuilder text = new StringBuilder();

                for (int i = 0; i < 1001; i++)
                {
                    text.Append("e2e640l" + tag + "x" + i + ",e2e640l" + tag + "x" + i + "@" + Domain + "\n");
                }

                HttpResponseMessage post = await UsersImportTests.PostImportAsync(client, text.ToString());
                string body = await post.Content.ReadAsStringAsync();

                r.Verify("結果の表を出さない（取り込まない）", !body.Contains("import-results"),
                    "出さない", body.Contains("import-results") ? "**出た**" : "出さない");
                // **貼った一覧が欄に戻る**（名前に 1000 を含む行が在る）ので、文面の形で見る
                string decoded = WebUtility.HtmlDecode(body);
                bool reason = decoded.Contains("up to 1000") || decoded.Contains("1000 行まで");

                r.Verify("上限を超えたと出す", reason,
                    "上限（1000 行まで）の文面", reason ? "出た" : "**出ない**");

                string index = await (await UsersAdmin.IndexAsync(client)).Content.ReadAsStringAsync();
                bool created = UsersAdmin.FindId(index, first) != null;

                if (created)
                {
                    for (int i = 0; i < 1001; i++)
                    {
                        await UsersAdmin.DeleteByUserNameAsync(client, "e2e640l" + tag + "x" + i);
                    }
                }

                r.Verify("先頭の行の利用者も作らない", !created, "作らない", created ? "**作った**" : "作らない");
            }

            r.Done();
        }

        /// <summary>RT-640.4 上流からの ID 連携で、取り込んだ利用者に結び付く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64004_上流からのID連携で取り込んだ利用者に結び付く(string targetKey)
        {
            string upstream;

            using (IdPClient probe = this.Client(targetKey))
            {
                upstream = await IdFederation.SkipIfUpstreamIsDownAsync(probe);
            }

            TestReport r = this.Report("RT-640.4",
                "一括取り込みで事前に登録した利用者（上流と違う利用者名・同じメアド）に、上流からの ID 連携で結び付き、新しい利用者を作らない",
                "**事前の登録の目的は、上流の利用者を下流の決まった利用者に結び付けること**（#633・#640）。"
                + "**結び付くのは、上流が検証済みと言ったメアド**（#140）。",
                "設計：UsersAdminController.Import の remarks / #633 / #640");

            r.Target(TestEnv.Target(targetKey).DisplayName + " ← 上流 " + upstream + "（単数キーの上流）");

            string tag = Guid.NewGuid().ToString("N").Substring(0, 8);
            string upstreamName = "e2e640u" + tag;
            string importedName = "e2e640i" + tag;
            string email = upstreamName + "@" + Domain;

            try
            {
                r.Step("(0) 上流の管理画面で利用者を作り、下流に、違う利用者名・同じメアドで取り込む");

                await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.UpstreamKey, upstreamName, email);

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    await UsersAdmin.SkipIfLockedDownAsync(admin);

                    Dictionary<int, (bool Created, string Outcome)> results =
                        await UsersImportTests.ImportAsync(admin, importedName + "," + email);

                    Assert.True(results.ContainsKey(1) && results[1].Created, "前提: 取り込めること");
                }

                r.Step("(1) OIDC の ID 連携でサインインする");

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await IdFederationProvisioningTests.SignInUpstreamAsync(client, upstream, upstreamName),
                        "前提: 上流に " + upstreamName + " でサインインできること");

                    FederationResult fed = await IdFederation.FederateAsync(client, "");

                    Assert.True(fed.Authorized, "前提: 上流が認可コードを返すこと");

                    bool signedIn = await Saml2Federation.IsSignedInAsync(client);

                    r.Verify("ID 連携でサインインする", signedIn,
                        "サインインする", signedIn ? "サインインした" : "**サインインしない**");
                    r.VerifyEqual("サインインしたのは、取り込んだメアドの利用者", email,
                        signedIn ? await Saml2Federation.SignedInEmailAsync(client) : "");
                }

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    string index = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();

                    r.Verify("上流の利用者名で、新しい利用者を作らない（取り込んだ利用者に結び付いた）",
                        UsersAdmin.FindId(index, upstreamName) == null && UsersAdmin.FindId(index, importedName) != null,
                        upstreamName + " は無く、" + importedName + " が在る",
                        (UsersAdmin.FindId(index, upstreamName) == null ? "無い" : "**在る**") + "・"
                        + (UsersAdmin.FindId(index, importedName) != null ? "在る" : "**無い**"));
                }
            }
            finally
            {
                await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.UpstreamKey, upstreamName);

                try
                {
                    using (IdPClient admin = this.Client(targetKey))
                    {
                        await admin.SignInAsAdministratorAsync();
                        await UsersAdmin.DeleteByUserNameAsync(admin, importedName);
                        await UsersAdmin.DeleteByUserNameAsync(admin, upstreamName);
                    }
                }
                catch (Exception)
                {
                    // **後片付けの失敗で、テストの結果を変えない**（名前は毎回違う）。
                }
            }

            r.Done();
        }

        /// <summary>一覧を送る</summary>
        /// <param name="client">管理者でサインインした IdPClient</param>
        /// <param name="text">一覧</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostImportAsync(IdPClient client, string text)
        {
            string body = await (await client.GetAsync("/UsersAdmin/Import")).Content.ReadAsStringAsync();

            return await client.PostFormAsync("/UsersAdmin/Import", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(body) },
                { "Text", text }
            });
        }

        /// <summary>一覧を取り込み、行ごとの結果を返す</summary>
        /// <param name="client">管理者でサインインした IdPClient</param>
        /// <param name="text">一覧</param>
        /// <returns>行の番号ごとの、作ったかと結果の文面</returns>
        internal static async Task<Dictionary<int, (bool Created, string Outcome)>> ImportAsync(IdPClient client, string text)
        {
            HttpResponseMessage post = await UsersImportTests.PostImportAsync(client, text);
            string body = await post.Content.ReadAsStringAsync();

            Assert.True(post.StatusCode == HttpStatusCode.OK && body.Contains("import-results"),
                "前提: 取り込みの結果の表が出ること（HTTP " + (int)post.StatusCode + "）");

            return UsersImportTests.ResultRow.Matches(body).Cast<Match>().ToDictionary(
                m => int.Parse(m.Groups["line"].Value),
                m => (m.Groups["created"].Value == "true", WebUtility.HtmlDecode(m.Groups["outcome"].Value).Trim()));
        }
    }
}
