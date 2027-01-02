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
//*  2026/12/20  玄人 幸道         RT-582.1〜.4（STS 専用モードの上流との OIDC・SAML2 の連携、閉じた画面、トークンと UserInfo の値）を足した（#582）
//*  2026/12/20  玄人 幸道         RT-596.1（STS 専用モードの GDPR の個人データの削除）を足した（#596）
//*  2026/12/21  玄人 幸道         RT-595.3 を、サインアウトの前の refresh_token が使えるままであることを確かめる形に直した（#579）
//*  2026/12/21  玄人 幸道         STS 専用モードで、セッションを一覧して 1 つ終える RT-579.6 を足した（#579）
//*  2026/12/31  玄人 幸道         認可・ROPC・サインインの確かめの部品を、LDAP の上流のテスト（LdapUpstreamTests）から使えるようにした（#641）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Container;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-594・RT-595・RT-582. STS 専用モード（`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` が
    /// 3 つとも false）の配備で、サインインでき（#594）、利用者の状態が残り（#595）、ハイブリッド IdP の上流として使えること（#582）。
    /// </summary>
    /// <remarks>
    /// | ID | 内容 |
    /// |---|---|
    /// | **`RT-594.1`** | **STS 専用モードの上流コンテナで、管理者（`AdministratorUID`）のメアドでも利用者名でもサインインでき、サインインの画面へ戻されない。誤ったパスワードでは入れない** |
    /// | **`RT-595.1`** | **サインインし直しても `sub` が変わらず、2 回目の認可では同意を求めない**（同意の記録が残る） |
    /// | **`RT-595.2`** | **誤ったパスワードを `MaxFailedAccessAttemptsBeforeLockout` 回送ると、正しいパスワードでも入れない。ロックアウトの時間が過ぎれば入れる** |
    /// | **`RT-595.3`** | **サインアウトの後、写した認証 Cookie が断られる。サインアウトの前に出した refresh_token は使えるまま**（その端末のセッションだけを終える。#579） |
    /// | **`RT-582.1`** | **ホストの下流（両版）が、STS 専用モードの上流と OIDC で連携し、外のストアの利用者として下流にサインインできる。2 回目も同じ利用者** |
    /// | **`RT-582.2`** | **同じことを SAML2 で** |
    /// | **`RT-582.3`** | **管理者でも、利用者の登録・属性の編集・管理の画面が開かない。同意の記録の画面は開く** |
    /// | **`RT-582.4`** | **id_token・UserInfo の利用者の値は外のストアの値で、ROPC も外のストアのパスワードで確かめる** |
    /// | **`RT-579.6`** | **サインインしているセッションの一覧が開き、外のストアのパスワードで、ほかのセッションを 1 つ終えられる** |
    /// | **`RT-596.1`** | **GDPR の個人データの削除は 500 にならず、MPAS が持つ分を消す。以前のセッションと refresh_token は通らず、サインインし直せ、同意は求め直し、`sub` は変わらない** |
    ///
    /// - **以前は、メアドでは 500**（STS 専用モードの `FindByEmail` が `StopUserStoreException` を投げた）、
    ///   **利用者名ではサインインの失敗**（STS 専用モードの `FindByName` が、入力を `AdministratorUID` のメアドとしか比べなかった）だった。
    ///   **#151 でサインインの画面が `@` を含む入力をメアドとして引くようにしてから、誰もサインインできなかった**
    /// - **利用者の引き方は、雛形の「テスト用のコード」**（`CmnUserStore` が管理者を返す）。**サインインできるのは管理者だけ**
    /// - **相手は `container/E2E` の `stsonly`（net10.0 版だけ）。** net48 版は E2E では測っていない（#594・#595 で手で確かめた）。
    ///   **`RT-582.1`・`.2` は、ホストの両版を下流にする**（下流の管理画面で stsonly の上流の行を足し、終わったら消す）
    /// - **stsonly の管理者は、ホストの下流の管理者と分けてある**（compose。同じメアドだと、連携で下流の管理者に結び付く。#582）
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

        /// <summary>RT-582.1 で下流に足す上流の行の鍵</summary>
        private const string OidcUpstreamKey = "e2e_rt582_oidc";

        /// <summary>RT-582.2 で下流に足す上流の行の鍵</summary>
        private const string Saml2UpstreamKey = "e2e_rt582_saml2";

        /// <summary>RT-582.3 で開かないことを確かめる画面（GET）</summary>
        private static readonly string[] ClosedScreens = new string[]
        {
            "/Account/Register",
            "/Manage/Index",
            "/Manage/ChangeUserName",
            "/Manage/ChangeEmail",
            "/Manage/ChangePassword",
            "/Manage/SetPassword",
            "/Manage/AddPhoneNumber",
            "/Manage/ManageLogins",
            "/UsersAdmin",
            "/RolesAdmin",
            "/IdFederationAdmin",
            "/SoftwareStatementAdmin"
        };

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
                    "**STS 専用モードの配備で、サインアウトの後、写した認証 Cookie が断られる。サインアウトの前の refresh_token は使えるまま**",
                    "**サインアウトで、サーバの側でもその端末のセッションを終える**（セッションの記録を消す。#579。#559 から #579 までは SecurityStamp を変えていた）。"
                    + "**refresh_token は、ブラウザのセッションと切り離して扱う**（人の判断。#579。SecurityStamp を変える操作で失効する）。"
                    + "**以前は、STS 専用モードの利用者の状態を保管しなかったので、写した Cookie がサインアウトの後も通った**",
                    "OWASP ASVS 5.0.0 7.4.1 / #595 / #559 / #579");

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

                r.Verify("サインアウトの前の refresh_token は使えるまま（その端末のセッションだけを終える。#579）",
                    after.StatusCode == HttpStatusCode.OK,
                    "200", "HTTP " + (int)after.StatusCode + " " + (after.String("error") ?? ""));

                r.Done();
            }
        }

        #endregion

        #region RT-582.1・RT-582.2

        /// <summary>RT-582.1 ホストの下流が、STS 専用モードの上流と OIDC で連携できる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT58201_STS専用モードの上流とOIDCで連携できる(string targetKey)
        {
            await this.FederateWithStsOnlyAsync(targetKey, "oidc");
        }

        /// <summary>RT-582.2 ホストの下流が、STS 専用モードの上流と SAML2 で連携できる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT58202_STS専用モードの上流とSAML2で連携できる(string targetKey)
        {
            await this.FederateWithStsOnlyAsync(targetKey, "saml2");
        }

        /// <summary>RT-582.1・.2 の本体</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">oidc / saml2</param>
        /// <returns>Task</returns>
        private async Task FederateWithStsOnlyAsync(string targetKey, string protocol)
        {
            bool oidc = protocol == "oidc";

            using (IdPClient sts = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient admin = this.Client(targetKey))
            using (IdPClient first = this.Client(targetKey))
            using (IdPClient second = this.Client(targetKey))
            {
                StsOnlySignInTests.AssertStsOnly(sts);

                await admin.SignInAsAdministratorAsync();
                string index = await IdFederationAdmin.SkipIfLockedDownAsync(admin);

                TestReport r = oidc
                    ? this.Report("RT-582.1",
                        "**ホストの下流が、STS 専用モードの上流と OIDC で連携し、外のストアの利用者として下流にサインインできる。2 回目の連携でも、下流の同じ利用者になる**",
                        "**STS 専用モードは、既存の利用者のストアを連携するだけの上流**（ハイブリッド IdP の上流）として使う。"
                        + "**上流の利用者は外のストア（`IExternalUserDirectory`）で引き、`sub` は変わらない**（#595）ので、"
                        + "**下流は 2 回目の連携でも、同じ上流の利用者（iss と sub）を同じ下流の利用者に結び付ける**",
                        "OIDC Core 1.0 §3.1 / #582 / #595")
                    : this.Report("RT-582.2",
                        "**ホストの下流が、STS 専用モードの上流と SAML2 で連携し、外のストアの利用者として下流にサインインできる。2 回目の連携でも、下流の同じ利用者になる**",
                        "**SAML2 の ID 連携も、STS 専用モードの上流で成り立つ**（上流は IdP の役で Assertion を返し、下流は SP の役で受ける）。"
                        + "**NameID と属性は、外のストアの利用者の値**",
                        "SAML Profiles §4.1 / #582 / #595");

                r.Target(admin.Target.DisplayName + " ← 上流 " + sts.Target.BaseUrl + "（STS 専用モード。管理画面で足した " + protocol + " の行）");

                string clientId = Environment.GetEnvironmentVariable("E2E_IdFederationClientId_" + targetKey);
                string clientSecret = Environment.GetEnvironmentVariable("E2E_IdFederationClientSecret_" + targetKey);

                //  **上流（stsonly）には、1 つ目の上流と同じクライアントを登録してある**（compose の stsonly）。
                Skip.If(string.IsNullOrEmpty(clientId) || (oidc && string.IsNullOrEmpty(clientSecret)),
                    "上流のクライアントが分かりません（test.ps1 が E2E_IdFederationClientId_" + targetKey + " を渡す）。");

                string origin = sts.Target.BaseUrl.TrimEnd('/');
                string key = oidc ? StsOnlySignInTests.OidcUpstreamKey : StsOnlySignInTests.Saml2UpstreamKey;
                string email = sts.Config.Get("AdministratorUID");
                Dictionary<string, string> discovered = new Dictionary<string, string>();

                using (JsonDocument discovery = JsonDocument.Parse(
                    await (await sts.GetAsync(origin + "/.well-known/openid-configuration")).Content.ReadAsStringAsync()))
                {
                    foreach (string name in new string[] {
                        "issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri" })
                    {
                        discovered[name] = discovery.RootElement.GetProperty(name).GetString();
                    }
                }

                string issuer = discovered["issuer"];

                if (IdFederationAdmin.Contains(index, key))
                {
                    await IdFederationAdmin.DeleteAsync(admin, key);
                }

                try
                {
                    r.Step("(1) 下流の管理画面で、STS 専用モードの上流（" + origin + "）の " + protocol + " の行を足す");

                    Dictionary<string, string> extra = oidc
                        ? new Dictionary<string, string>()
                        {
                            { "ClientID", clientId },
                            { "ClientSecret", clientSecret },
                            //  **口と鍵は、上流の Discovery の値**（行には口を書く。Discovery の URL だけでは使える行にならない）
                            { "AuthorizeEndpoint", discovered["authorization_endpoint"] },
                            { "TokenEndpoint", discovered["token_endpoint"] },
                            { "UserInfoEndpoint", discovered["userinfo_endpoint"] },
                            { "JwkSetUri", discovered["jwks_uri"] }
                        }
                        : new Dictionary<string, string>()
                        {
                            { "ClientID", clientId },
                            { "MetadataUrl", origin + "/samlmetadata" },
                            { "SsoEndpoint", origin + "/saml2request" },
                            //  **stsonly は 1 つ目の上流と同じ鍵で署名する**（compose の stsonly の「署名鍵」）
                            { "CerFilePath", admin.Config.X509Path("SHA256RSA_Upstream.cer") }
                        };

                    HttpResponseMessage create = await IdFederationAdmin.CreateAsync(
                        admin, key, protocol, "E2E RT-582 STS only (" + protocol + ")", issuer, extra);

                    Assert.True(
                        create.StatusCode == HttpStatusCode.Found
                        || create.StatusCode == HttpStatusCode.Redirect
                        || create.StatusCode == HttpStatusCode.SeeOther,
                        "前提: 上流の行を足せること（HTTP " + (int)create.StatusCode + "）");

                    r.Step("(2) 上流で、外のストアの利用者（stsonly の管理者。値は出さない）でサインインしておき、下流でその上流を選んで連携する");

                    string firstEmail = await StsOnlySignInTests.FederateOnceAsync(r, first, sts, origin, key, oidc, targetKey);

                    r.Verify("下流にサインインした利用者は、上流の外のストアの利用者（メアドが同じ）", firstEmail == email,
                        "stsonly の管理者のメアド", firstEmail == email ? "同じ（値は出さない）" : "**違う（" + (string.IsNullOrEmpty(firstEmail) ? "空" : "別のメアド") + "）**");

                    r.Step("(3) 別のブラウザで、もう一度サインインして連携する");

                    string secondEmail = await StsOnlySignInTests.FederateOnceAsync(r, second, sts, origin, key, oidc, targetKey);

                    r.Verify("2 回目の連携でも、下流の同じ利用者になる", !string.IsNullOrEmpty(secondEmail) && secondEmail == firstEmail,
                        "1 回目と同じ利用者", secondEmail == firstEmail ? "同じ" : "**違う**");
                }
                finally
                {
                    await IdFederationAdmin.DeleteAsync(admin, key);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-582.3

        /// <summary>RT-582.3 STS 専用モードでは、管理者でも、利用者の登録・属性の編集・管理の画面が開かない</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT58203_STS専用モードでは登録と属性の編集と管理の画面が開かない()
        {
            using (IdPClient client = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-582.3",
                    "**STS 専用モードの配備では、管理者でサインインしても、利用者の登録・属性の編集・利用者とロールと上流の管理の画面が開かない。同意の記録の画面は開く**",
                    "**利用者の属性は外のストアが持つ**ので、**MPAS の画面から利用者を作る・属性を変える・管理する口を閉じる**"
                    + "（`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` が 3 つとも false）。"
                    + "**同意の記録は MPAS が持つ状態**（#595 の影の行の子の表）なので、利用者が見て取り消せる",
                    "設計：13_CONFIGURATION.md の STS 専用モード / #582");

                r.Target(client.Target.DisplayName + "（" + client.Target.BaseUrl + "）");

                StsOnlySignInTests.AssertStsOnly(client);
                await StsOnlySignInTests.SignInAsAdministratorAsync(client);

                r.Step("(1) 管理者でサインインし、閉じた画面を開く");

                foreach (string path in StsOnlySignInTests.ClosedScreens)
                {
                    HttpResponseMessage res = await client.GetAsync(path);
                    string html = await res.Content.ReadAsStringAsync();
                    bool closed = res.StatusCode != HttpStatusCode.OK || StsOnlySignInTests.IsErrorScreen(html);

                    r.Verify(path + " は開かない", closed,
                        "画面を出さない（エラーの画面・エラーの応答）", closed ? "出さない" : "**画面を出した**");

                    //  **閉じ方は画面で違う**（登録・属性の編集はエラーの画面を 200 で、管理の画面は例外で 500）。判定はしない
                    r.Observe(path + " の応答", "HTTP " + (int)res.StatusCode);
                }

                r.Step("(2) 同意の記録の画面は開く");

                HttpResponseMessage consent = await client.GetAsync("/Manage/ConsentGrants");
                bool opened = consent.StatusCode == HttpStatusCode.OK
                    && !StsOnlySignInTests.IsErrorScreen(await consent.Content.ReadAsStringAsync());

                r.Verify("/Manage/ConsentGrants は開く", opened,
                    "HTTP 200（エラーの画面でない）", "HTTP " + (int)consent.StatusCode + (opened ? "" : "（**開かない**）"));

                r.Done();
            }
        }

        #endregion

        #region RT-582.4

        /// <summary>RT-582.4 STS 専用モードの上流が出す id_token・UserInfo・ROPC は、外のストアの利用者の値</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT58204_STS専用モードのトークンとUserInfoは外のストアの利用者の値()
        {
            using (IdPClient client = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-582.4",
                    "**STS 専用モードの上流が出す id_token と UserInfo の利用者の値（メアド・`preferred_username`）は、外のストアの利用者の値。ROPC も外のストアのパスワードで確かめる**",
                    "**利用者の属性とパスワードは外のストアが持つ**（`IExternalUserDirectory`。既定の実装は設定の管理者を返す）。"
                    + "**影の行（MPAS の `Users` の行）はパスワードのハッシュを持たない**ので、**ROPC も外のストアで確かめる**",
                    "OIDC Core 1.0 §5.3.2 / RFC 6749 §4.3.2 / #582 / #595");

                r.Target(client.Target.DisplayName + "（" + client.Target.BaseUrl + "）");

                StsOnlySignInTests.AssertStsOnly(client);

                string email = client.Config.Get("AdministratorUID") ?? "";
                string userName = email.Substring(0, Math.Max(0, email.IndexOf('@')));

                Assert.False(string.IsNullOrEmpty(userName), "前提: AdministratorUID がメアドの形であること");

                r.Step("(1) 管理者でサインインし、認可コードの経路で id_token と access_token を取る");

                await StsOnlySignInTests.SignInAsAdministratorAsync(client);
                Dictionary<string, string> parameters = StsOnlySignInTests.AuthorizeParameters();
                parameters["scope"] = "openid profile email";

                AuthZResponse authz = await client.AuthorizeAndGrantAsync(parameters);
                JsonResponse token = await StsOnlySignInTests.ExchangeAsync(client, authz);
                string idToken = token.String("id_token");
                string accessToken = token.String("access_token");

                Assert.False(string.IsNullOrEmpty(accessToken), "前提: access_token が出ること（HTTP " + (int)token.StatusCode + "）");

                r.Step("(2) UserInfo の利用者の値を、外のストアの値と比べる（値は出さない）");

                JsonResponse userInfo = await client.UserInfoAsync(accessToken);
                string sub = Jwt.String(Jwt.Payload(idToken), "sub");

                r.Verify("UserInfo の sub は、id_token の sub と同じ", !string.IsNullOrEmpty(sub) && userInfo.String("sub") == sub,
                    "同じ", userInfo.String("sub") == sub ? "同じ" : "**違う（HTTP " + (int)userInfo.StatusCode + "）**");
                r.Verify("UserInfo の email は、外のストアのメアド", userInfo.String("email") == email,
                    "外のストアのメアド", userInfo.String("email") == email ? "同じ" : "**違う**");
                r.Verify("UserInfo の preferred_username は、外のストアの利用者名", userInfo.String("preferred_username") == userName,
                    "外のストアの利用者名", userInfo.String("preferred_username") == userName ? "同じ" : "**違う**");
                r.Observe("UserInfo の email_verified", userInfo.String("email_verified") ?? "(無し)");

                r.Step("(3) ROPC で、外のストアのパスワードを確かめる");

                JsonResponse wrong = await StsOnlySignInTests.PasswordGrantAsync(client, email, client.Config.Get("AdministratorPWD") + "x");

                r.Verify("誤ったパスワードの ROPC は断られる（invalid_grant）",
                    wrong.StatusCode == HttpStatusCode.BadRequest && wrong.String("error") == "invalid_grant",
                    "400 invalid_grant", "HTTP " + (int)wrong.StatusCode + " " + (wrong.String("error") ?? ""));

                JsonResponse right = await StsOnlySignInTests.PasswordGrantAsync(client, email, client.Config.Get("AdministratorPWD"));

                r.Verify("正しいパスワードの ROPC は access_token を出す",
                    right.StatusCode == HttpStatusCode.OK && !string.IsNullOrEmpty(right.String("access_token")),
                    "200 access_token", "HTTP " + (int)right.StatusCode + " " + (right.String("error") ?? ""));

                r.Done();
            }
        }

        #endregion

        #region RT-596.1

        /// <summary>RT-596.1 STS 専用モードで、GDPR の個人データの削除は MPAS が持つ分を消し、外のストアの利用者は残る</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT59601_STS専用モードでGDPRの個人データを削除できる()
        {
            using (IdPClient signedIn = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient copied = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient again = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-596.1",
                    "**STS 専用モードの配備で、GDPR の個人データの削除は 500 にならず、MPAS が持つ分（影の行と、同意などの子の表）を消す。外のストアの利用者は残り、サインインし直せる**",
                    "**MPAS は、外のストアの利用者の状態を、影の行と子の表に持つ**（#595）ので、**その個人データを利用者が消せる**。"
                    + "**外のストアの利用者は、外のストアの管理者が扱う**ので消さない。**消した後は SecurityStamp が新しくなる**ので、以前のセッションと refresh_token は通らない。"
                    + "**以前は、STS 専用モードで利用者の削除を止めていたので、500 になった**",
                    "#596 / #595");

                r.Target(signedIn.Target.DisplayName + "（" + signedIn.Target.BaseUrl + "）");

                StsOnlySignInTests.AssertStsOnly(signedIn);

                int interval = StsOnlySignInTests.IntOf(signedIn, "SecurityStampValidateIntervalFromSeconds", 10);

                r.Step("(1) サインインして同意し、id_token と refresh_token を取り、認証 Cookie を別のクライアントへ写す");

                await StsOnlySignInTests.SignInAsAdministratorAsync(signedIn);
                AuthZResponse authz = await signedIn.AuthorizeAndGrantAsync(StsOnlySignInTests.AuthorizeParameters());
                JsonResponse token = await StsOnlySignInTests.ExchangeAsync(signedIn, authz);
                string refreshToken = token.String("refresh_token");
                string sub = Jwt.String(Jwt.Payload(token.String("id_token")), "sub");

                Assert.False(string.IsNullOrEmpty(refreshToken), "前提: refresh_token が出ること（HTTP " + (int)token.StatusCode + "）");

                copied.CopyCookiesFrom(signedIn);

                Assert.True(await StsOnlySignInTests.IsNotSentToSignInAsync(copied), "前提: 写した Cookie でサインインした状態であること");

                r.Step("(2) GDPR の画面で、個人データの削除を押す");

                HttpResponseMessage page = await signedIn.GetAsync("/Manage/ManageGdprData");
                string html = await page.Content.ReadAsStringAsync();

                Assert.True(page.StatusCode == HttpStatusCode.OK && html.Contains("/Manage/DeleteGdprPersonalData"),
                    "前提: GDPR の画面が開き、削除のフォームが在ること（CanUseGdprFunction。HTTP " + (int)page.StatusCode + "）");

                HttpResponseMessage deleted = await signedIn.PostFormAsync("/Manage/DeleteGdprPersonalData", new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", Html.Antiforgery(html) }
                });
                string location = deleted.Headers.Location == null ? "" : deleted.Headers.Location.ToString();
                bool done = (deleted.StatusCode == HttpStatusCode.Found || deleted.StatusCode == HttpStatusCode.Redirect
                    || deleted.StatusCode == HttpStatusCode.SeeOther) && location.IndexOf("Error", StringComparison.OrdinalIgnoreCase) < 0;

                r.Verify("削除は 500 にならず、ホームへ戻る（削除できた）", done,
                    "リダイレクト（エラーの画面でない）", "HTTP " + (int)deleted.StatusCode + (string.IsNullOrEmpty(location) ? "" : " → " + location));

                r.Verify("削除の後は、サインアウトしている", !await StsOnlySignInTests.IsNotSentToSignInAsync(signedIn),
                    "サインインの画面へ戻される", "（同上）");

                r.Step("(3) 写した Cookie が断られるまで待つ（上限 = 間隔 + " + StsOnlySignInTests.MarginSeconds + " 秒）");

                DateTime deadline = DateTime.UtcNow.AddSeconds(interval + StsOnlySignInTests.MarginSeconds);
                bool alive = true;

                while (alive && DateTime.UtcNow < deadline)
                {
                    alive = await StsOnlySignInTests.IsNotSentToSignInAsync(copied);

                    if (alive)
                    {
                        await Task.Delay(1000);
                    }
                }

                r.Verify("削除の前に写した認証 Cookie は、サインインした状態として通らない", !alive,
                    "断られる", alive ? "**通ったまま**" : "断られる");

                JsonResponse refreshed = await StsOnlySignInTests.RefreshAsync(signedIn, refreshToken);

                r.Verify("削除の前の refresh_token は断られる（invalid_grant）",
                    refreshed.StatusCode == HttpStatusCode.BadRequest && refreshed.String("error") == "invalid_grant",
                    "400 invalid_grant", "HTTP " + (int)refreshed.StatusCode + " " + (refreshed.String("error") ?? ""));

                r.Step("(4) 外のストアの利用者は残るので、サインインし直せる。同意の記録は消えたので、同意を求め直す。sub は変わらない");

                await StsOnlySignInTests.SignInAsAdministratorAsync(again);
                AuthZResponse second = await again.AuthorizeAsync(StsOnlySignInTests.AuthorizeParameters());

                r.Verify("サインインし直した後の認可では、同意を求め直す（同意の記録が消えた）", second.NeedsConsent,
                    "同意の画面を出す", second.NeedsConsent ? "出した" : "**出さない（同意の記録が残っている）**");

                if (second.NeedsConsent)
                {
                    second = await again.GrantConsentAsync(second);
                }

                string subAgain = await StsOnlySignInTests.SubOfCodeAsync(again, second);

                r.Verify("sub は変わらない（外のストアの識別子が同じ）", !string.IsNullOrEmpty(sub) && sub == subAgain,
                    "削除の前と同じ", sub == subAgain ? "同じ" : "**違う**");

                r.Done();
            }
        }

        #endregion

        #region RT-579.6

        /// <summary>RT-579.6 STS 専用モードで、サインインしているセッションを一覧し、1 つ終える</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT57906_STS専用モードでセッションを一覧して終える()
        {
            using (IdPClient first = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient second = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-579.6",
                    "**STS 専用モードの配備で、/Manage/Sessions が開き、外のストアのパスワードを確かめて、ほかのブラウザのセッションを 1 つ終えられる**",
                    "**セッションは MPAS の状態**なので、STS 専用モードでも一覧して終えられる（同意の一覧と同じ）。"
                    + "**影の行はパスワードのハッシュを持たない**ので、パスワードを持たない利用者として断らず、外のストアで確かめる（#595）。",
                    "OWASP ASVS 5.0.0 7.5.2 / #579 / #595");

                r.Target(first.Target.DisplayName + "（" + first.Target.BaseUrl + "）");
                StsOnlySignInTests.AssertStsOnly(first);

                r.Step("(1) 2 つのブラウザでサインインする");

                await StsOnlySignInTests.SignInAsAdministratorAsync(first);
                await StsOnlySignInTests.SignInAsAdministratorAsync(second);

                r.Step("(2) 1 つ目のブラウザで一覧を開き、もう 1 件を、外のストアのパスワードで終える");

                string list = await first.GetStringAsync("/Manage/Sessions");
                System.Text.RegularExpressions.Match other = System.Text.RegularExpressions.Regex.Match(
                    list ?? "", "<tr data-session=\"([^\"]+)\" data-current=\"false\"");

                r.Verify("一覧に、いまのセッションでない行が在る", other.Success, "在る", other.Success ? "在る" : "**無い**");

                HttpResponseMessage ended = await first.PostFormAsync("/Manage/EndSession",
                    new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(list) },
                        { "handle", other.Groups[1].Value },
                        { "password", first.Config.Get("AdministratorPWD") }
                    });

                string location = ended.Headers.Location?.ToString() ?? "";
                r.Verify("一覧へ戻り、終えたことを知らせる", location.Contains("EndSessionSuccess"),
                    "Message=EndSessionSuccess へのリダイレクト",
                    "HTTP " + (int)ended.StatusCode + " → " + (string.IsNullOrEmpty(location) ? "（無し）" : location));

                r.Verify("2 つ目のブラウザのセッションは断られる", !await second.IsSessionAliveAsync(), "断られる", "断られる");
                r.Verify("1 つ目のブラウザは、サインインしたまま", await first.IsSessionAliveAsync(), "サインインしたまま", "サインインしたまま");

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>STS 専用モードのコンテナであることを確かめる</summary>
        /// <param name="client">IdPClient</param>
        internal static void AssertStsOnly(IdPClient client)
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
        /// <remarks>**stsldap にも、同じクライアントを登録してある**（compose。LdapUpstreamTests も使う。#641）</remarks>
        internal static Dictionary<string, string> AuthorizeParameters()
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
        internal static async Task<string> SubOfCodeAsync(IdPClient client, AuthZResponse authz)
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
        internal static async Task<bool> IsNotSentToSignInAsync(IdPClient client)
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

        /// <summary>上流（stsonly）でサインインし、下流で連携して、下流でサインインした利用者のメアドを返す</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient（下流。上流の Cookie も持つ）</param>
        /// <param name="sts">IdPClient（stsonly。設定を読むだけ）</param>
        /// <param name="origin">上流の URL</param>
        /// <param name="key">下流に足した上流の行の鍵</param>
        /// <param name="oidc">OIDC か（でなければ SAML2）</param>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>下流でサインインした利用者のメアド（できなければ空）</returns>
        private static async Task<string> FederateOnceAsync(
            TestReport r, IdPClient client, IdPClient sts, string origin, string key, bool oidc, string targetKey)
        {
            //  **部品（`IdFederation.SignInUpstreamAsync`）は上流の種データの利用者で入る**ので、stsonly の管理者で入る分はここに持つ
            HttpResponseMessage get = await client.GetAsync(origin + "/Account/Login");
            HttpResponseMessage post = await client.PostFormAsync(origin + "/Account/Login", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(await get.Content.ReadAsStringAsync()) },
                { "Email", sts.Config.Get("AdministratorUID") },
                { "Password", sts.Config.Get("AdministratorPWD") },
                { "RememberMe", "false" },
                { "submitButtonName", "normal_signin" }
            });

            Assert.True(post.StatusCode == HttpStatusCode.Found || post.StatusCode == HttpStatusCode.Redirect
                || post.StatusCode == HttpStatusCode.SeeOther, "前提: 上流（stsonly）にサインインできること");

            if (oidc)
            {
                FederationResult fed = await IdFederation.FederateAsync(client, TestEnv.TestUserName(targetKey), key);

                if (!fed.Authorized && fed.AuthorizeResponse != null)
                {
                    //  **出なかったときの手掛かり**（判定しない。クエリの値は出さない）
                    Uri location = fed.AuthorizeResponse.Headers.Location;
                    string html = await fed.AuthorizeResponse.Content.ReadAsStringAsync();
                    System.Text.RegularExpressions.Match title = System.Text.RegularExpressions.Regex.Match(html ?? "", "<title>([^<]*)</title>");

                    r.Observe("上流の認可エンドポイントの応答",
                        "HTTP " + (int)fed.AuthorizeResponse.StatusCode
                        + (location == null ? "" : " → " + (location.IsAbsoluteUri ? location.GetLeftPart(UriPartial.Path) : location.OriginalString.Split('?')[0]))
                        + (title.Success ? "（" + title.Groups[1].Value.Trim() + "）" : ""));
                }

                r.Verify("上流は認可コードを返す", fed.Authorized, "code あり", fed.Authorized ? "あり（値は伏せる）" : "**無し**");
            }
            else
            {
                Saml2FederationResult fed = await Saml2Federation.FederateAsync(client, key);

                r.Verify("上流の SSO へ送られる", !string.IsNullOrEmpty(fed.SsoUrl),
                    "上流へリダイレクト", string.IsNullOrEmpty(fed.SsoUrl) ? "**リダイレクトしない**" : "した");
            }

            bool signedIn = await IdFederation.IsSignedInAsync(client);

            r.Verify("下流にサインインできている", signedIn, "保護された画面が開く", signedIn ? "開いた" : "**ログイン画面へ戻された**");

            return signedIn ? await Saml2Federation.SignedInEmailAsync(client) : "";
        }

        /// <summary>閉じた画面か（エラーの画面）</summary>
        /// <param name="html">応答の本文</param>
        /// <returns>エラーの画面なら true</returns>
        private static bool IsErrorScreen(string html)
        {
            return (html ?? "").IndexOf("<title>Error", StringComparison.Ordinal) >= 0;
        }

        /// <summary>ROPC</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード</param>
        /// <returns>応答</returns>
        internal static Task<JsonResponse> PasswordGrantAsync(IdPClient client, string userName, string password)
        {
            return client.TokenWithBasicAuthAsync(new Dictionary<string, string>()
            {
                { "grant_type", "password" },
                { "username", userName },
                { "password", password },
                { "scope", "openid profile email" }
            }, StsOnlySignInTests.ClientId, StsOnlySignInTests.ClientSecret);
        }

        #endregion
    }
}
