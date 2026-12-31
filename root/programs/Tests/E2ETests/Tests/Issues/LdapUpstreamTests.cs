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
//* クラス名        ：LdapUpstreamTests
//* クラス日本語名  ：RT-641.4〜.6 STS 専用モードの上流が、LDAP の利用者でサインインさせ、LDAP の検索を挿し込ませない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#641）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Container;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-641.4〜.6. STS 専用モードの上流（`stsldap`）が、外のストアの LDAP の実装（`root/programs/Samples/LdapUserDirectory`）で、
    /// LDAP の利用者でサインインさせ（パスワードは LDAP の bind で確かめる）、LDAP の検索を挿し込ませないこと（#641）。
    /// </summary>
    /// <remarks>
    /// | ID | 内容 |
    /// |---|---|
    /// | **`RT-641.4`** | **サインインの画面で、LDAP の利用者が、利用者名（`uid`）でもメアド（`mail`）でも入れ、どちらでも同じ `sub`（UUID の形）になる** |
    /// | **`RT-641.5`** | **ROPC で、LDAP のパスワードでトークンが出る。`sub` は 2 回とも同じで、別の LDAP の利用者とは違う** |
    /// | **`RT-641.6`** | **誤ったパスワード・居ない利用者・フィルタの挿し込み（`*`・`)(`）・2 人が持つメアド・空のパスワードでは、画面でも ROPC でも入れない** |
    ///
    /// - **相手は `container/E2E` の `stsldap`（net10.0 版だけ）と `ldap`（OpenLDAP）。** 利用者は LDAP の種の利用者（`container/E2E/ldap/entrypoint.sh`）
    /// - **LDAP の利用者のパスワードは、`ldap` のコンテナの環境変数（`LDAP_USER_PASSWORD`）から読む**（テストに書かない。`14_TESTING.md` 9 節）
    /// - **`ldap` は、認証なしの bind（DN と空のパスワード）をわざと許す**（RFC 4513 §5.1.2。許すサーバでも、実装が空のパスワードを断ることを測る）
    /// - **フィルタの挿し込み**：`ldapuser*` はエスケープしなければ 2 人に当たり、`*` は全員に当たる。`ldapuser1)(uid=*` は条件を足して `ldapuser1` に当たる。
    ///   **実装は値をエスケープし（RFC 4515 §3）、1 人に決まらなければ居ないとする**（2 人が同じメアドを持つ `shared641@ldap.e2e.example`、
    ///   2 人が同じ uid を持つ `dupuid641` で測る。**3 人に当たる `triple641@ldap.e2e.example`・`triuid641` は、検索の上限（2 件）を超えた分岐**で、500 にしないことも測る）
    /// - **誤ったパスワードは、ロックアウトの数えに入る**（`stsldap` は 15 秒）ので、**`ldapuser2` で送る**（`ldapuser1` のサインインを測るテストと重ねない）
    /// - **ROPC の `username` は利用者名で引く**（通常のモードと同じ。メアドでは引かない）
    /// </remarks>
    public class LdapUpstreamTests : TargetTestBase
    {
        /// <summary>LDAP の種の利用者（`container/E2E/ldap/entrypoint.sh`）</summary>
        private const string User1 = "ldapuser1";

        /// <summary>同じ利用者のメアド</summary>
        private const string User1Email = "ldapuser1@ldap.e2e.example";

        /// <summary>LDAP の種の、もう 1 人の利用者（誤ったパスワードを送る）</summary>
        private const string User2 = "ldapuser2";

        /// <summary>LDAP のコンテナ（compose のサービス名）</summary>
        private const string LdapService = "ldap";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public LdapUpstreamTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-641.4

        /// <summary>RT-641.4 サインインの画面で、LDAP の利用者が利用者名でもメアドでも入れ、同じ sub になる</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT64104_LDAPの利用者が利用者名でもメアドでもサインインできる()
        {
            string password = LdapUpstreamTests.UserPassword();

            using (IdPClient byName = ContainerTargets.Client(ContainerTargets.StsLdapKey))
            using (IdPClient byEmail = ContainerTargets.Client(ContainerTargets.StsLdapKey))
            {
                TestReport r = this.Report("RT-641.4",
                    "**STS 専用モードの上流が、外のストアの LDAP の実装で、LDAP の利用者を利用者名（`uid`）でもメアド（`mail`）でもサインインさせ、どちらでも同じ `sub` になる**",
                    "**利用者は LDAP で引き、パスワードは LDAP の bind で確かめる**（MPAS はハッシュを持たない。#595）。"
                    + "**`sub` は LDAP の変わらない識別子（`entryUUID`）から作る**ので、引き方によらず同じになる",
                    "OIDC Core 1.0 §5.7 / #595 / #641");

                r.Target(byName.Target.DisplayName + "（" + byName.Target.BaseUrl + "）");
                LdapUpstreamTests.AssertLdapDirectory(byName);

                r.Step("(1) 利用者名（`" + LdapUpstreamTests.User1 + "`）と LDAP のパスワード（値は出さない）でサインインし、認可コードの経路で id_token を取る");

                bool nameSignedIn = await byName.TrySignInAsync(LdapUpstreamTests.User1, password);
                bool nameKept = nameSignedIn && await StsOnlySignInTests.IsNotSentToSignInAsync(byName);

                r.Verify("利用者名でサインインでき、保護された画面でサインインの画面へ戻されない", nameKept,
                    "入れる", nameKept ? "入れた" : "**入れなかった**");

                string sub1 = nameKept ? await LdapUpstreamTests.SubOfAsync(byName) : null;

                r.Step("(2) 別のブラウザで、メアド（`" + LdapUpstreamTests.User1Email + "`）でサインインし、id_token を取る");

                bool emailSignedIn = await byEmail.TrySignInAsync(LdapUpstreamTests.User1Email, password);
                bool emailKept = emailSignedIn && await StsOnlySignInTests.IsNotSentToSignInAsync(byEmail);

                r.Verify("メアドでサインインでき、保護された画面でサインインの画面へ戻されない", emailKept,
                    "入れる", emailKept ? "入れた" : "**入れなかった**");

                string sub2 = emailKept ? await LdapUpstreamTests.SubOfAsync(byEmail) : null;

                r.Verify("`sub` は UUID の形（LDAP の `entryUUID` から作る）", Guid.TryParseExact(sub1 ?? "", "D", out _),
                    "UUID", Guid.TryParseExact(sub1 ?? "", "D", out _) ? "UUID" : "**UUID でない（" + (sub1 ?? "無し") + "）**");
                r.Verify("利用者名とメアドの `sub` は同じ（同じ LDAP の利用者）", !string.IsNullOrEmpty(sub1) && sub1 == sub2,
                    "同じ", (!string.IsNullOrEmpty(sub1) && sub1 == sub2) ? "同じ" : "**違う**");

                r.Done();
            }
        }

        #endregion

        #region RT-641.5

        /// <summary>RT-641.5 ROPC で、LDAP のパスワードでトークンが出て、sub が変わらない</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT64105_ROPCでLDAPのパスワードでトークンが出る()
        {
            string password = LdapUpstreamTests.UserPassword();

            using (IdPClient client = ContainerTargets.Client(ContainerTargets.StsLdapKey))
            {
                TestReport r = this.Report("RT-641.5",
                    "**STS 専用モードの上流の ROPC が、LDAP のパスワードでトークンを出し、`sub` は 2 回とも同じで、別の LDAP の利用者とは違う**",
                    "**ROPC も、パスワードを LDAP の bind で確かめる**（影の行はパスワードのハッシュを持たない。#595）。"
                    + "**`sub` は LDAP の利用者ごとに決まり、変わらない**",
                    "RFC 6749 §4.3.2 / OIDC Core 1.0 §5.7 / #641");

                r.Target(client.Target.DisplayName + "（" + client.Target.BaseUrl + "）");
                LdapUpstreamTests.AssertLdapDirectory(client);

                r.Step("(1) `" + LdapUpstreamTests.User1 + "` の LDAP のパスワードで、ROPC を 2 回送る");

                string first = await LdapUpstreamTests.RopcSubAsync(r, client, LdapUpstreamTests.User1, password, "1 回目");
                string second = await LdapUpstreamTests.RopcSubAsync(r, client, LdapUpstreamTests.User1, password, "2 回目");

                r.Verify("2 回の id_token の `sub` は同じ", !string.IsNullOrEmpty(first) && first == second,
                    "同じ", (!string.IsNullOrEmpty(first) && first == second) ? "同じ" : "**違う**");

                r.Step("(2) 別の LDAP の利用者（`" + LdapUpstreamTests.User2 + "`）で、ROPC を送る");

                string other = await LdapUpstreamTests.RopcSubAsync(r, client, LdapUpstreamTests.User2, password, "別の利用者");

                r.Verify("別の LDAP の利用者の `sub` は違う", !string.IsNullOrEmpty(other) && other != first,
                    "違う", (!string.IsNullOrEmpty(other) && other != first) ? "違う" : "**同じか、出ない**");

                r.Done();
            }
        }

        #endregion

        #region RT-641.6

        /// <summary>RT-641.6 誤ったパスワード・居ない利用者・フィルタの挿し込み・空のパスワードでは入れない</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT64106_LDAPの検索を挿し込めず空のパスワードでは入れない()
        {
            string password = LdapUpstreamTests.UserPassword();

            using (IdPClient client = ContainerTargets.Client(ContainerTargets.StsLdapKey))
            {
                TestReport r = this.Report("RT-641.6",
                    "**STS 専用モードの上流で、誤ったパスワード・居ない利用者・LDAP のフィルタの挿し込み・空のパスワードでは、サインインの画面でも ROPC でも入れない**",
                    "**利用者名・メアドは外から来た値なので、LDAP のフィルタに埋め込む前にエスケープする**（RFC 4515 §3。しなければ `*` で別の利用者に当たる）。"
                    + "**1 人に決まらない値（2 人が持つメアド）では、どちらの利用者にもしない**。"
                    + "**空のパスワードの simple bind は、認証なしの bind として通るサーバがある**（RFC 4513 §5.1.2）ので、bind する前に断る",
                    "RFC 4515 §3 / RFC 4513 §5.1.2 / #641");

                r.Target(client.Target.DisplayName + "（" + client.Target.BaseUrl + "）");
                LdapUpstreamTests.AssertLdapDirectory(client);

                //  **パスワードは、LDAP の利用者のパスワード**（挿し込みで別の利用者に当たれば、その利用者として通る）
                List<KeyValuePair<string, string>> cases = new List<KeyValuePair<string, string>>()
                {
                    new KeyValuePair<string, string>("誤ったパスワード（" + LdapUpstreamTests.User2 + "）", LdapUpstreamTests.User2),
                    new KeyValuePair<string, string>("居ない利用者", "nouser641"),
                    new KeyValuePair<string, string>("前方一致の挿し込み（ldapuser*）", "ldapuser*"),
                    new KeyValuePair<string, string>("全員に当たる挿し込み（*）", "*"),
                    new KeyValuePair<string, string>("条件を足す挿し込み（ldapuser1)(uid=*）", "ldapuser1)(uid=*"),
                    new KeyValuePair<string, string>("メアドの挿し込み（*@ldap.e2e.example）", "*@ldap.e2e.example"),
                    new KeyValuePair<string, string>("2 人が持つメアド（shared641@ldap.e2e.example）", "shared641@ldap.e2e.example"),
                    new KeyValuePair<string, string>("3 人が持つメアド（triple641@ldap.e2e.example。検索の上限を超える）", "triple641@ldap.e2e.example"),
                    new KeyValuePair<string, string>("2 人が持つ uid（dupuid641）", "dupuid641"),
                    new KeyValuePair<string, string>("3 人が持つ uid（triuid641。検索の上限を超える）", "triuid641")
                };

                r.Step("(1) サインインの画面で送る（誤ったパスワードの場合だけ、パスワードを変える）");

                foreach (KeyValuePair<string, string> c in cases)
                {
                    using (IdPClient attempt = ContainerTargets.Client(ContainerTargets.StsLdapKey))
                    {
                        bool wrong = c.Value == LdapUpstreamTests.User2;
                        bool signedIn = await attempt.TrySignInAsync(c.Value, wrong ? password + "x" : password);

                        r.Verify("画面：" + c.Key + " では入れない", !signedIn,
                            "入れない", signedIn ? "**入れた**" : "入れない");
                    }
                }

                r.Step("(1') 検索の上限を超える入力で、サインインの画面が 500 にならない（居ないとして断る）");

                foreach (string over in new[] { "triple641@ldap.e2e.example", "triuid641" })
                {
                    using (IdPClient attempt = ContainerTargets.Client(ContainerTargets.StsLdapKey))
                    {
                        HttpResponseMessage get = await attempt.GetAsync("/Account/Login");
                        HttpResponseMessage post = await attempt.PostFormAsync("/Account/Login", new Dictionary<string, string>()
                        {
                            { "__RequestVerificationToken", Html.Antiforgery(await get.Content.ReadAsStringAsync()) },
                            { "Email", over },
                            { "Password", password },
                            { "RememberMe", "false" },
                            { "submitButtonName", "normal_signin" }
                        });

                        r.Verify("画面：" + over + " は 500 にしない", (int)post.StatusCode != 500,
                            "500 でない", "HTTP " + (int)post.StatusCode);
                    }
                }

                r.Step("(2) ROPC で送る（空のパスワードも）");

                foreach (KeyValuePair<string, string> c in cases)
                {
                    bool wrong = c.Value == LdapUpstreamTests.User2;
                    JsonResponse res = await StsOnlySignInTests.PasswordGrantAsync(client, c.Value, wrong ? password + "x" : password);

                    LdapUpstreamTests.VerifyInvalidGrant(r, "ROPC：" + c.Key, res);
                }

                JsonResponse empty = await StsOnlySignInTests.PasswordGrantAsync(client, LdapUpstreamTests.User1, "");

                LdapUpstreamTests.VerifyInvalidGrant(r, "ROPC：空のパスワード（" + LdapUpstreamTests.User1 + "）", empty);

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>LDAP の利用者のパスワード（`ldap` のコンテナの環境変数）。読めなければ Skip する</summary>
        /// <returns>パスワード</returns>
        internal static string UserPassword()
        {
            List<string> env = ContainerTargets.ServiceEnv(LdapUpstreamTests.LdapService);

            Skip.If(env == null,
                "LDAP のコンテナが起動していません。container\\E2E\\2_DockerComposeUp.bat で建ててください（#641）。");

            string entry = env.FirstOrDefault(x => x.StartsWith("LDAP_USER_PASSWORD=", StringComparison.Ordinal));

            Skip.If(entry == null, "LDAP のコンテナの LDAP_USER_PASSWORD を読めません（#641）。");

            return entry.Substring("LDAP_USER_PASSWORD=".Length);
        }

        /// <summary>STS 専用モードで、外のストアが LDAP の実装であることを確かめる</summary>
        /// <param name="client">IdPClient</param>
        private static void AssertLdapDirectory(IdPClient client)
        {
            StsOnlySignInTests.AssertStsOnly(client);

            Assert.True((client.Config.Get("ExternalUserDirectoryType") ?? "").IndexOf("LdapUserDirectory", StringComparison.Ordinal) >= 0,
                "前提: ExternalUserDirectoryType が LDAP のサンプルであること（container/E2E/docker-compose.yml の stsldap）");
        }

        /// <summary>サインインしたブラウザで、認可コードの経路の id_token の sub を取る</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>sub</returns>
        private static async Task<string> SubOfAsync(IdPClient client)
        {
            AuthZResponse authz = await client.AuthorizeAndGrantAsync(StsOnlySignInTests.AuthorizeParameters());

            return await StsOnlySignInTests.SubOfCodeAsync(client, authz);
        }

        /// <summary>ROPC を送り、id_token の sub を返す（出なければ null）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード</param>
        /// <param name="label">検証の名前</param>
        /// <returns>sub</returns>
        private static async Task<string> RopcSubAsync(TestReport r, IdPClient client, string userName, string password, string label)
        {
            JsonResponse res = await StsOnlySignInTests.PasswordGrantAsync(client, userName, password);
            string idToken = res.String("id_token");
            bool ok = res.StatusCode == HttpStatusCode.OK && !string.IsNullOrEmpty(res.String("access_token")) && !string.IsNullOrEmpty(idToken);

            r.Verify("ROPC（" + label + "）は access_token と id_token を出す", ok,
                "200 access_token・id_token", "HTTP " + (int)res.StatusCode + " " + (res.String("error") ?? ""));

            return ok ? Jwt.String(Jwt.Payload(idToken), "sub") : null;
        }

        /// <summary>ROPC が invalid_grant で断ったことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">検証の名前</param>
        /// <param name="res">応答</param>
        private static void VerifyInvalidGrant(TestReport r, string label, JsonResponse res)
        {
            bool refused = res.StatusCode == HttpStatusCode.BadRequest && res.String("error") == "invalid_grant";

            r.Verify(label + " は断られる（invalid_grant）", refused,
                "400 invalid_grant", "HTTP " + (int)res.StatusCode + " " + (res.String("error") ?? ""));
        }

        #endregion
    }
}
