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
//* クラス名        ：StsOnlySignInTests
//* クラス日本語名  ：RT-594・RT-595 STS 専用モードでサインインでき、利用者の状態が残る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/20  玄人 幸道         新規（#594）
//*  2026/12/20  玄人 幸道         RT-595.1〜.3（sub が変わらない・ロックアウト・サインアウトでセッションが終わる）を足した（#595）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Globalization;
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
    /// RT-594・RT-595. STS 専用モード（`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` が
    /// 3 つとも false）の配備で、サインインでき（#594）、利用者の状態が残ること（#595）。
    /// </summary>
    /// <remarks>
    /// | ID | 内容 |
    /// |---|---|
    /// | **`RT-594.1`** | **STS 専用モードの上流コンテナで、管理者（`AdministratorUID`）のメアドでも利用者名でもサインインでき、サインインの画面へ戻されない。誤ったパスワードでは入れない** |
    /// | **`RT-595.1`** | **サインインし直しても `sub` が変わらず、2 回目の認可では同意を求めない**（同意の記録が残る） |
    /// | **`RT-595.2`** | **誤ったパスワードを `MaxFailedAccessAttemptsBeforeLockout` 回送ると、正しいパスワードでも入れない。ロックアウトの時間が過ぎれば入れる** |
    /// | **`RT-595.3`** | **サインアウトの後、写した認証 Cookie が断られ、サインアウトの前に出した refresh_token も断られる** |
    ///
    /// - **以前は、メアドでは 500**（STS 専用モードの `FindByEmail` が `StopUserStoreException` を投げた）、
    ///   **利用者名ではサインインの失敗**（STS 専用モードの `FindByName` が、入力を `AdministratorUID` のメアドとしか比べなかった）だった。
    ///   **#151 でサインインの画面が `@` を含む入力をメアドとして引くようにしてから、誰もサインインできなかった**
    /// - **利用者の引き方は、雛形の「テスト用のコード」**（`CmnUserStore` が管理者を返す）。**サインインできるのは管理者だけ**
    /// - **相手は `container/E2E` の `stsonly`（net10.0 版だけ）。** net48 版は E2E では測っていない（#594・#595 で手で確かめた）
    /// - **#595 までは、STS 専用モードの利用者は引くたびに新しい Id で作り直され、何も保管しなかった**ので、
    ///   **サインインのたびに `sub` が変わり、ロックアウトが効かず、サインアウトでサーバの側のセッションが終わらなかった。**
    ///   **今は、外のストア（`IExternalUserDirectory`。既定は設定の管理者だけを返す）で引いた利用者の、MPAS の `Users` の行（影の行）に状態を持つ**
    /// - **利用者は管理者 1 人だけ**なので、**RT-595.2 はロックアウトが解けるまで待ってから終える**（`stsonly` のロックアウトの時間は 15 秒。
    ///   **同じクラスのテストは順に動く**ので、ほかのテストと重ならない。**STS 専用のコンテナを使うテストは、このクラスに置く**）
    /// </remarks>
    public class StsOnlySignInTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public StsOnlySignInTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-594.1

        /// <summary>RT-594.1 STS 専用モードで、メアドでも利用者名でもサインインできる</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT59401_STS専用モードでメアドでも利用者名でもサインインできる()
        {
            using (IdPClient byEmail = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient byName = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient wrong = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-594.1",
                    "**STS 専用モードの配備で、管理者のメアドでも利用者名でもサインインでき、誤ったパスワードでは入れない**",
                    "**STS 専用モードの利用者の引き方（`FindById`・`FindByName`・`FindByEmail`）が、同じ利用者を返す。**"
                    + "**以前は、メアドでは 500（`FindByEmail` が例外を投げた）、利用者名ではサインインの失敗（`FindByName` がメアドとしか比べなかった）で、誰もサインインできなかった**",
                    "#594 / #151");

                r.Target(byEmail.Target.DisplayName + "（" + byEmail.Target.BaseUrl + "）");

                foreach (string key in new string[] {
                    "EnableSignupProcess", "EnableEditingOfUserAttribute", "EnableAdministrationOfUsersAndRoles" })
                {
                    Assert.True(string.Equals(byEmail.Config.Get(key), "false", StringComparison.OrdinalIgnoreCase),
                        "前提: " + key + " が false であること（STS 専用モード。container/E2E/docker-compose.yml の stsonly）");
                }

                string email = byEmail.Config.Get("AdministratorUID") ?? "";
                string password = byEmail.Config.Get("AdministratorPWD");
                int at = email.IndexOf('@');

                Assert.True(0 < at, "前提: AdministratorUID がメアドの形であること");

                string userName = email.Substring(0, at);

                r.Step("(1) 管理者のメアド（`AdministratorUID`）でサインインする（値は出さない）");

                bool emailSignedIn = await byEmail.TrySignInAsync(email, password);

                r.Verify("メアドでサインインできる", emailSignedIn,
                    "できる", emailSignedIn ? "できた" : "**できなかった**");

                bool emailKept = emailSignedIn && await StsOnlySignInTests.IsNotSentToSignInAsync(byEmail);

                r.Verify("サインインの後、保護された画面でサインインの画面へ戻されない", emailKept,
                    "戻されない", emailKept ? "戻されない" : "**戻された（サインインしていない）**");

                r.Step("(2) 管理者の利用者名（`AdministratorUID` の `@` の前）でサインインする");

                bool nameSignedIn = await byName.TrySignInAsync(userName, password);

                r.Verify("利用者名でサインインできる", nameSignedIn,
                    "できる", nameSignedIn ? "できた" : "**できなかった**");

                bool nameKept = nameSignedIn && await StsOnlySignInTests.IsNotSentToSignInAsync(byName);

                r.Verify("サインインの後、保護された画面でサインインの画面へ戻されない", nameKept,
                    "戻されない", nameKept ? "戻されない" : "**戻された（サインインしていない）**");

                r.Step("(3) 対照：メアドと誤ったパスワードでは入れない");

                bool wrongSignedIn = await wrong.TrySignInAsync(email, "Wrong_" + Guid.NewGuid().ToString("N"));

                r.Verify("誤ったパスワードではサインインできない", !wrongSignedIn,
                    "できない", wrongSignedIn ? "**できた**" : "できない");

                r.Done();
            }
        }

        #endregion

        #region RT-595

        /// <summary>`stsonly` に登録した、1 つ目のクライアント（`container/E2E/docker-compose.yml`。テスト用の値）</summary>
        private const string ClientId = "e2e1c0de0000000000000000000000c1";

        /// <summary>同じクライアントの秘密（テスト用の値。`container/E2E/docker-compose.yml` と test.ps1 の `IdFederationClients`）</summary>
        private const string ClientSecret = "E2E_dY3kQ8pR6tW1vZ4xA7bN0mS5jL2hG9fC";

        /// <summary>同じクライアントの redirect_uri</summary>
        private const string RedirectUri = "https://localhost:44300/Account/IDFederationRedirectEndPoint";

        /// <summary>待つ上限に足す秒数</summary>
        private const int MarginSeconds = 20;

        /// <summary>RT-595.1 STS 専用モードで、サインインし直しても sub が変わらない</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT59501_STS専用モードでサインインし直してもsubが変わらない()
        {
            using (IdPClient first = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient second = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-595.1",
                    "**STS 専用モードの配備で、サインインし直しても `sub` が変わらず、同意の記録が残る**",
                    "**`sub` は利用者の変わらない識別子**（iss と組で、RP が頼れる唯一の識別子）。"
                    + "**以前は、STS 専用モードの利用者を引くたびに新しい Id で作り直したので、サインインのたびに `sub` が変わり、同意も毎回求めた**",
                    "OIDC Core 1.0 §5.7 / #595");

                r.Target(first.Target.DisplayName + "（" + first.Target.BaseUrl + "）");
                StsOnlySignInTests.AssertStsOnly(first);

                r.Step("(1) サインインし、認可コードの経路で id_token を取る");

                string sub1 = await StsOnlySignInTests.SignInAndGetSubAsync(first);

                r.Step("(2) 別のクライアント（別のブラウザ）でサインインし直し、もう一度 id_token を取る");

                await StsOnlySignInTests.SignInAsAdministratorAsync(second);
                AuthZResponse authz = await second.AuthorizeAsync(StsOnlySignInTests.AuthorizeParameters());

                r.Verify("2 回目の認可では、同意の画面を出さない（1 回目の同意の記録が残る）", !authz.NeedsConsent,
                    "出さない", authz.NeedsConsent ? "**出した（同意の記録が残っていない）**" : "出さない");

                if (authz.NeedsConsent)
                {
                    authz = await second.GrantConsentAsync(authz);
                }

                string sub2 = await StsOnlySignInTests.SubOfCodeAsync(second, authz);

                r.Verify("2 回の id_token の `sub` が同じ", !string.IsNullOrEmpty(sub1) && sub1 == sub2,
                    "同じ", (!string.IsNullOrEmpty(sub1) && sub1 == sub2) ? "同じ" : "**違う**");

                r.Done();
            }
        }

        /// <summary>RT-595.2 STS 専用モードで、ロックアウトが効く</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT59502_STS専用モードでロックアウトが効く()
        {
            using (IdPClient probe = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-595.2",
                    "**STS 専用モードの配備で、誤ったパスワードを続けて送ると、正しいパスワードでも入れなくなる**",
                    "**総当たりへの備え（ロックアウト）が、STS 専用モードでも効く。**"
                    + "**以前は、STS 専用モードの利用者の失敗の数えを保管しなかったので、何回誤っても、次の正しいパスワードで入れた**",
                    "OWASP ASVS 5.0.0 6.3.1 / #595");

                r.Target(probe.Target.DisplayName + "（" + probe.Target.BaseUrl + "）");
                StsOnlySignInTests.AssertStsOnly(probe);

                int max = StsOnlySignInTests.IntOf(probe, "MaxFailedAccessAttemptsBeforeLockout", 5);
                int lockout = StsOnlySignInTests.IntOf(probe, "DefaultAccountLockoutTimeSpanFromSeconds", 300);
                r.Observe("ロックアウトまでの失敗の回数", max.ToString(CultureInfo.InvariantCulture));
                r.Observe("ロックアウトの時間（秒）", lockout.ToString(CultureInfo.InvariantCulture));

                Assert.True(lockout <= 60,
                    "前提: stsonly のロックアウトの時間が 60 秒以下であること（container/E2E/docker-compose.yml。解けるまで待つため）");

                string email = probe.Config.Get("AdministratorUID");
                string password = probe.Config.Get("AdministratorPWD");

                r.Step("(1) 誤ったパスワードを " + max + " 回送る");

                for (int i = 0; i < max; i++)
                {
                    using (IdPClient wrong = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
                    {
                        Assert.False(await wrong.TrySignInAsync(email, "Wrong_" + Guid.NewGuid().ToString("N")),
                            "前提: 誤ったパスワードではサインインできないこと");
                    }
                }

                DateTime lockedAt = DateTime.UtcNow;

                try
                {
                    r.Step("(2) 正しいパスワードでサインインする");

                    bool signedIn;

                    using (IdPClient right = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
                    {
                        signedIn = await right.TrySignInAsync(email, password);
                    }

                    r.Verify("ロックアウトの間は、正しいパスワードでも入れない", !signedIn,
                        "入れない", signedIn ? "**入れた（失敗の数えが残っていない）**" : "入れない");
                }
                finally
                {
                    //  **ほかのテストのために、ロックアウトが解けるまで待つ**（解けたことも確かめる）
                    r.Step("(3) ロックアウトの時間が過ぎてから、正しいパスワードでサインインする");

                    DateTime deadline = lockedAt.AddSeconds(lockout + StsOnlySignInTests.MarginSeconds);
                    TimeSpan wait = lockedAt.AddSeconds(lockout + 1) - DateTime.UtcNow;

                    if (wait > TimeSpan.Zero)
                    {
                        await Task.Delay(wait);
                    }

                    bool released = false;

                    while (!released && DateTime.UtcNow < deadline)
                    {
                        using (IdPClient after = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
                        {
                            released = await after.TrySignInAsync(email, password);
                        }

                        if (!released)
                        {
                            await Task.Delay(1000);
                        }
                    }

                    r.Verify("ロックアウトの時間が過ぎれば、正しいパスワードで入れる", released,
                        "入れる", released ? "入れる" : "**入れない**");
                }

                r.Done();
            }
        }

        /// <summary>RT-595.3 STS 専用モードで、サインアウトでセッションが終わる</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT59503_STS専用モードでサインアウトでセッションが終わる()
        {
            using (IdPClient signedIn = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient copied = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-595.3",
                    "**STS 専用モードの配備で、サインアウトの後、写した認証 Cookie と、サインアウトの前の refresh_token が断られる**",
                    "**サインアウトで、サーバの側でもセッションを終える**（SecurityStamp を変える。#559）。"
                    + "**以前は、STS 専用モードの利用者の SecurityStamp を保管しなかったので、写した Cookie がサインアウトの後も通った**",
                    "OWASP ASVS 5.0.0 7.4.1 / #595 / #559");

                r.Target(signedIn.Target.DisplayName + "（" + signedIn.Target.BaseUrl + "）");
                StsOnlySignInTests.AssertStsOnly(signedIn);

                int interval = StsOnlySignInTests.IntOf(signedIn, "SecurityStampValidateIntervalFromSeconds", 10);
                r.Observe("SecurityStamp の確かめの間隔（秒）", interval.ToString(CultureInfo.InvariantCulture));

                r.Step("(1) サインインして refresh_token を取り、認証 Cookie を別のクライアントへ写す");

                await StsOnlySignInTests.SignInAsAdministratorAsync(signedIn);
                AuthZResponse authz = await signedIn.AuthorizeAndGrantAsync(StsOnlySignInTests.AuthorizeParameters());
                JsonResponse token = await StsOnlySignInTests.ExchangeAsync(signedIn, authz);
                string refreshToken = token.String("refresh_token");

                Assert.False(string.IsNullOrEmpty(refreshToken), "前提: refresh_token が出ること（HTTP " + (int)token.StatusCode + "）");

                copied.CopyCookiesFrom(signedIn);
                Assert.True(await StsOnlySignInTests.IsNotSentToSignInAsync(copied), "前提: 写した Cookie でサインインした状態であること");

                JsonResponse before = await StsOnlySignInTests.RefreshAsync(signedIn, refreshToken);
                Assert.True(before.StatusCode == HttpStatusCode.OK, "前提: サインアウトの前は refresh_token で更新できること（HTTP " + (int)before.StatusCode + "）");
                refreshToken = before.String("refresh_token") ?? refreshToken;

                r.Step("(2) サインアウトする");

                await signedIn.SignOutAsync();

                r.Step("(3) 写した Cookie が断られるまで待つ（上限 = 間隔 + " + StsOnlySignInTests.MarginSeconds + " 秒）");

                DateTime start = DateTime.UtcNow;
                DateTime deadline = start.AddSeconds(interval + StsOnlySignInTests.MarginSeconds);
                bool alive = true;

                while (alive && DateTime.UtcNow < deadline)
                {
                    alive = await StsOnlySignInTests.IsNotSentToSignInAsync(copied);

                    if (alive)
                    {
                        await Task.Delay(1000);
                    }
                }

                r.Observe("断られるまでの秒数（上限まで待ったなら上限）",
                    ((int)(DateTime.UtcNow - start).TotalSeconds).ToString(CultureInfo.InvariantCulture));

                r.Verify("サインアウトの前に写した認証 Cookie は、サインインした状態として通らない", !alive,
                    "断られる", alive ? "**通ったまま（サーバの側でセッションが終わっていない）**" : "断られる");

                r.Step("(4) サインアウトの前に出した refresh_token で更新する");

                JsonResponse after = await StsOnlySignInTests.RefreshAsync(signedIn, refreshToken);
                bool refused = after.StatusCode == HttpStatusCode.BadRequest && after.String("error") == "invalid_grant";

                r.Verify("サインアウトの前の refresh_token は断られる（invalid_grant）", refused,
                    "400 invalid_grant", "HTTP " + (int)after.StatusCode + " " + (after.String("error") ?? ""));

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>STS 専用モードのコンテナであることを確かめる</summary>
        /// <param name="client">IdPClient</param>
        private static void AssertStsOnly(IdPClient client)
        {
            foreach (string key in new string[] {
                "EnableSignupProcess", "EnableEditingOfUserAttribute", "EnableAdministrationOfUsersAndRoles" })
            {
                Assert.True(string.Equals(client.Config.Get(key), "false", StringComparison.OrdinalIgnoreCase),
                    "前提: " + key + " が false であること（STS 専用モード。container/E2E/docker-compose.yml の stsonly）");
            }
        }

        /// <summary>管理者でサインインする（できなければ落とす）</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>Task</returns>
        private static async Task SignInAsAdministratorAsync(IdPClient client)
        {
            Assert.True(await client.TrySignInAsync(client.Config.Get("AdministratorUID"), client.Config.Get("AdministratorPWD")),
                "前提: 管理者でサインインできること");
        }

        /// <summary>認可要求のパラメタ（認可コード・openid・offline_access）</summary>
        /// <returns>パラメタ</returns>
        private static Dictionary<string, string> AuthorizeParameters()
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", StsOnlySignInTests.ClientId },
                { "redirect_uri", StsOnlySignInTests.RedirectUri },
                { "scope", "openid profile offline_access" },
                { "state", Guid.NewGuid().ToString("N") },
                { "nonce", Guid.NewGuid().ToString("N") }
            };
        }

        /// <summary>サインインし、認可コードの経路で id_token の sub を取る</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>sub</returns>
        private static async Task<string> SignInAndGetSubAsync(IdPClient client)
        {
            await StsOnlySignInTests.SignInAsAdministratorAsync(client);
            AuthZResponse authz = await client.AuthorizeAndGrantAsync(StsOnlySignInTests.AuthorizeParameters());

            return await StsOnlySignInTests.SubOfCodeAsync(client, authz);
        }

        /// <summary>認可コードを引き換え、id_token の sub を返す</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="authz">認可応答</param>
        /// <returns>sub</returns>
        private static async Task<string> SubOfCodeAsync(IdPClient client, AuthZResponse authz)
        {
            JsonResponse token = await StsOnlySignInTests.ExchangeAsync(client, authz);
            string idToken = token.String("id_token");

            Assert.False(string.IsNullOrEmpty(idToken), "前提: id_token が出ること（HTTP " + (int)token.StatusCode + "）");

            return Jwt.String(Jwt.Payload(idToken), "sub");
        }

        /// <summary>認可コードを引き換える</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="authz">認可応答</param>
        /// <returns>JsonResponse</returns>
        private static Task<JsonResponse> ExchangeAsync(IdPClient client, AuthZResponse authz)
        {
            Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが出ること（HTTP " + (int)authz.StatusCode + "）");

            return client.TokenWithBasicAuthAsync(new Dictionary<string, string>()
            {
                { "grant_type", "authorization_code" },
                { "code", authz.Code },
                { "redirect_uri", StsOnlySignInTests.RedirectUri }
            }, StsOnlySignInTests.ClientId, StsOnlySignInTests.ClientSecret);
        }

        /// <summary>refresh_token で更新する</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="refreshToken">refresh_token</param>
        /// <returns>JsonResponse</returns>
        private static Task<JsonResponse> RefreshAsync(IdPClient client, string refreshToken)
        {
            return client.TokenWithBasicAuthAsync(new Dictionary<string, string>()
            {
                { "grant_type", "refresh_token" },
                { "refresh_token", refreshToken }
            }, StsOnlySignInTests.ClientId, StsOnlySignInTests.ClientSecret);
        }

        /// <summary>設定の整数（読めなければ既定）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="key">キー</param>
        /// <param name="defaultValue">既定</param>
        /// <returns>値</returns>
        private static int IntOf(IdPClient client, string key, int defaultValue)
        {
            int value;
            return int.TryParse(client.Config.Get(key), NumberStyles.Integer, CultureInfo.InvariantCulture, out value)
                && value >= 0 ? value : defaultValue;
        }

        /// <summary>保護された画面（`/Manage/Index`）で、サインインの画面へ戻されないか</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>戻されなければ true</returns>
        /// <remarks>
        /// **STS 専用モードでは、属性の編集（`EnableEditingOfUserAttribute`）を閉じているので、画面はエラーになる。**
        /// **サインインしていなければ、サインインの画面へのリダイレクトになる**ので、それで見分ける。
        /// </remarks>
        private static async Task<bool> IsNotSentToSignInAsync(IdPClient client)
        {
            HttpResponseMessage res = await client.GetAsync("/Manage/Index");

            if (res.StatusCode == HttpStatusCode.Found
                || res.StatusCode == HttpStatusCode.Redirect
                || res.StatusCode == HttpStatusCode.SeeOther)
            {
                string location = res.Headers.Location == null ? "" : res.Headers.Location.ToString();

                return location.IndexOf("/Account/Login", StringComparison.OrdinalIgnoreCase) < 0;
            }

            return true;
        }

        #endregion
    }
}
