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
//* クラス名        ：IdFederationProvisioningTests
//* クラス日本語名  ：RT-633 初めての利用者を作らない上流（事前に登録した利用者だけ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#633）
//*  2026/12/31  玄人 幸道         上流へのサインインと、管理画面で利用者を作る・消す部品を、RT-639 から使えるようにした（#639）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Container
{
    /// <summary>
    /// RT-633. 上流の登録が作らないとした上流（`create_users=false`）からは、初めて来た利用者を作らない。
    /// </summary>
    /// <remarks>
    /// **ハイブリッド IdP の下流で、特定の上流の利用者だけを、事前に登録（ID の同期）した利用者に限る**ための印（#633）。
    ///
    /// **下流のコンテナ（net10.0 版）で測る**（人の判断）。**上流の行を複数持てるのは、このコンテナだけ**で、
    /// 両版のサイトの E2E は上流を単数キーで持つ（そこで印を立てると、ほかの ID 連携のテストが利用者を作れない）。
    ///
    /// | 上流の行（compose） | 相手 | 印 |
    /// |---|---|---|
    /// | `upstream2` / `upstream2_saml2` | 上流 2（44304） | 無し（作る） |
    /// | **`upstream2_synced` / `upstream2_synced_saml2`** | **同じ上流 2** | **`create_users=false`** |
    ///
    /// **相手・鍵・`client_id` は同じで、印だけが違う**ので、結果の違いは印から来る。
    /// **上流の利用者は、テストのたびに上流 2 の管理画面で作る**（管理画面で作る利用者はメアドが確認済みなので、上流は `email_verified` を true で返す）。
    ///
    /// | 段 | 渡すもの | 期待 |
    /// |---|---|---|
    /// | (1) | 下流に居ない利用者 A を、作らない行で | サインインせず、理由の画面（`ExternalLoginSignupDisabled`） |
    /// | (2) | 下流に居ない利用者 B を、作る行で（対照） | サインインする（作る） |
    /// | (3) | 下流の管理画面で A のメアドの利用者を事前に作り、A を作らない行で | サインインし、事前に作った利用者になる（メアドで結び付く） |
    /// | (4) | もう一度 A を、作らない行で（別のブラウザ） | サインインする（結び付いた行で引く） |
    /// </remarks>
    public class IdFederationProvisioningTests : TargetTestBase
    {
        /// <summary>上流 2 の作る行（OIDC）の鍵</summary>
        private const string OpenOidcKey = "upstream2";

        /// <summary>上流 2 の作る行（SAML2）の鍵</summary>
        private const string OpenSaml2Key = "upstream2_saml2";

        /// <summary>上流 2 の作らない行（OIDC）の鍵</summary>
        private const string SyncedOidcKey = "upstream2_synced";

        /// <summary>上流 2 の作らない行（SAML2）の鍵</summary>
        private const string SyncedSaml2Key = "upstream2_synced_saml2";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationProvisioningTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-633.1 作らない上流（OIDC）は、事前に登録していない利用者を作らず、事前に登録した利用者は結び付く</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT633_1_作らない上流のOIDCは事前に登録した利用者だけを通す()
        {
            await this.RunAsync("RT-633.1", "OIDC", IdFederationProvisioningTests.OpenOidcKey, IdFederationProvisioningTests.SyncedOidcKey);
        }

        /// <summary>RT-633.2 作らない上流（SAML2）は、事前に登録していない利用者を作らず、事前に登録した利用者は結び付く</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT633_2_作らない上流のSAML2は事前に登録した利用者だけを通す()
        {
            await this.RunAsync("RT-633.2", "SAML2", IdFederationProvisioningTests.OpenSaml2Key, IdFederationProvisioningTests.SyncedSaml2Key);
        }

        /// <summary>(1)〜(4) を回す</summary>
        /// <param name="id">テストの ID</param>
        /// <param name="protocol">OIDC / SAML2</param>
        /// <param name="openKey">作る行の鍵</param>
        /// <param name="syncedKey">作らない行の鍵</param>
        /// <returns>Task</returns>
        private async Task RunAsync(string id, string protocol, string openKey, string syncedKey)
        {
            using (IdPClient probe = ContainerTargets.Client(ContainerTargets.DownstreamKey))
            {
                string upstream2 = IdFederationProvisioningTests.SkipIfNotConfigured(probe, syncedKey);

                TestReport r = this.Report(id,
                    "上流の登録が作らないとした上流（" + protocol + "）からは、初めて来た利用者を作らず、下流に事前に登録した利用者は、メアドで結び付いてサインインする",
                    "**特定の上流の利用者だけを、事前に登録（ID の同期）した利用者に限れること**（#633）。"
                    + "**以前は上流によらず作っていた**（`Role_User`・`Role_Admin` も付く）。"
                    + "**作らない行と作る行は、相手・鍵・client_id が同じで、印（create_users）だけが違う。**"
                    + "**事前に登録した利用者への結び付けと、結び付いた後のサインインは変えない。**",
                    "設計：IdFederationUpstream.CreateUsers の remarks / #633");

                r.Target(probe.Target.DisplayName + " ← 上流 2（" + upstream2 + "）の " + syncedKey + " / " + openKey);

                string suffix = Guid.NewGuid().ToString("N").Substring(0, 8);
                string userA = "e2e633a" + suffix;
                string userB = "e2e633b" + suffix;
                string provisioned = "e2e633p" + suffix;
                string emailA = userA + "@example.com";

                try
                {
                    r.Step("(0) 上流 2 の管理画面で、上流の利用者 A・B を作る（下流には居ない）");

                    await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.Upstream2Key, userA, emailA);
                    await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.Upstream2Key, userB, userB + "@example.com");

                    r.Step("(1) A を、作らない行（" + syncedKey + "）で連携する");

                    Outcome refused = await IdFederationProvisioningTests.FederateAsync(protocol, upstream2, userA, syncedKey);

                    r.Verify("500 にしない", refused.StatusCode != 500, "500 でない", "HTTP " + refused.StatusCode);
                    r.Verify("下流にサインインしない", !refused.SignedIn,
                        "サインインしない", refused.SignedIn ? "**サインインした**" : "サインインしない");
                    r.Verify("作らない理由の画面を出す", IdFederationProvisioningTests.ShowsSignupDisabled(refused.Body),
                        "ExternalLoginSignupDisabled の文面",
                        IdFederationProvisioningTests.ShowsSignupDisabled(refused.Body) ? "出た" : "**出ない**");

                    r.Step("(2) 対照：B を、作る行（" + openKey + "）で連携する");

                    Outcome created = await IdFederationProvisioningTests.FederateAsync(protocol, upstream2, userB, openKey);

                    r.Verify("作る行では、初めての利用者を作ってサインインする", created.SignedIn,
                        "サインインする", created.SignedIn ? "サインインした" : "**サインインしない**（HTTP " + created.StatusCode + "）");

                    r.Step("(3) 下流の管理画面で A のメアドの利用者を事前に作り、A を、作らない行で連携する");

                    await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.DownstreamKey, provisioned, emailA);

                    Outcome linked = await IdFederationProvisioningTests.FederateAsync(protocol, upstream2, userA, syncedKey);

                    r.Verify("事前に登録した利用者は、作らない行でもサインインする", linked.SignedIn,
                        "サインインする", linked.SignedIn ? "サインインした" : "**サインインしない**（HTTP " + linked.StatusCode + "）");
                    r.VerifyEqual("サインインしたのは、事前に作った利用者（メアドで結び付いた）", emailA, linked.SignedInEmail);

                    r.Step("(4) もう一度 A を、作らない行で連携する（別のブラウザ）");

                    Outcome again = await IdFederationProvisioningTests.FederateAsync(protocol, upstream2, userA, syncedKey);

                    r.Verify("結び付いた後も、作らない行でサインインする", again.SignedIn,
                        "サインインする", again.SignedIn ? "サインインした" : "**サインインしない**（HTTP " + again.StatusCode + "）");
                }
                finally
                {
                    await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.Upstream2Key, userA);
                    await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.Upstream2Key, userB);
                    await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.DownstreamKey, provisioned);
                    await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.DownstreamKey, userB);
                }

                r.Note("**下流の操作ログには、上流の鍵の付いた行（Rejected creating a user by an ID federation because the upstream (…) does not create users.）が出る**"
                    + "（コンテナのログは、この部品では読まない）。");

                r.Done();
            }
        }

        #region 部品

        /// <summary>連携の結果</summary>
        internal sealed class Outcome
        {
            /// <summary>戻りの口の HTTP の状態コード</summary>
            public int StatusCode { get; set; }

            /// <summary>戻りの口の画面（リダイレクトでなければ）</summary>
            public string Body { get; set; } = "";

            /// <summary>下流にサインインしたか</summary>
            public bool SignedIn { get; set; }

            /// <summary>サインインした利用者のメアド（していなければ空）</summary>
            public string SignedInEmail { get; set; } = "";
        }

        /// <summary>新しいブラウザで、上流 2 に利用者でサインインし、下流で指した上流の行で連携する</summary>
        /// <param name="protocol">OIDC / SAML2</param>
        /// <param name="upstream2">上流 2 のオリジン</param>
        /// <param name="upstreamUserName">上流 2 の利用者名</param>
        /// <param name="key">下流の上流の行の鍵</param>
        /// <returns>結果</returns>
        internal static async Task<Outcome> FederateAsync(string protocol, string upstream2, string upstreamUserName, string key)
        {
            using (IdPClient client = ContainerTargets.Client(ContainerTargets.DownstreamKey))
            {
                Assert.True(await IdFederationProvisioningTests.SignInUpstreamAsync(client, upstream2, upstreamUserName),
                    "前提: 上流 2 に " + upstreamUserName + " でサインインできること");

                Outcome outcome = new Outcome();

                if (protocol == "SAML2")
                {
                    Saml2FederationResult fed = await Saml2Federation.FederateAsync(client, key);

                    Assert.True(!string.IsNullOrEmpty(fed.AcsUrl), "前提: 上流 2 が応答を返すこと（着いた先: " + fed.LandedOn + "）");

                    outcome.StatusCode = (int)fed.AcsStatusCode;
                    outcome.Body = fed.AcsBody ?? "";
                }
                else
                {
                    FederationResult fed = await IdFederation.FederateAsync(client, "", key);

                    Assert.True(fed.Authorized, "前提: 上流 2 が認可コードを返すこと");
                    Assert.True(fed.Callback != null, "前提: 下流の戻りの口へ送れること");

                    outcome.StatusCode = (int)fed.Callback.StatusCode;

                    if (fed.Callback.Headers.Location == null)
                    {
                        outcome.Body = await fed.Callback.Content.ReadAsStringAsync();
                    }
                }

                outcome.SignedIn = await Saml2Federation.IsSignedInAsync(client);

                if (outcome.SignedIn)
                {
                    outcome.SignedInEmail = await Saml2Federation.SignedInEmailAsync(client);
                }

                return outcome;
            }
        }

        /// <summary>作らない理由の画面か（#628 と同じ文面。英語・日本語のどちらか）</summary>
        /// <param name="body">画面</param>
        /// <returns>そうなら true</returns>
        internal static bool ShowsSignupDisabled(string body)
        {
            string text = WebUtility.HtmlDecode(body ?? "");

            return text.Contains("does not create new accounts")
                || text.Contains("新しいアカウントを作りません");
        }

        /// <summary>上流 2 に、指した利用者でサインインする</summary>
        /// <param name="client">IdPClient（下流のブラウザ）</param>
        /// <param name="origin">上流 2 のオリジン</param>
        /// <param name="userName">上流 2 の利用者名</param>
        /// <returns>サインインできたか</returns>
        /// <remarks>`IdFederation.SignInUpstreamAsync` と同じ送り方で、利用者だけを替える（あちらは種データの利用者に決まっている）。</remarks>
        internal static async Task<bool> SignInUpstreamAsync(IdPClient client, string origin, string userName)
        {
            HttpResponseMessage get = await client.GetAsync(origin + "/Account/Login");
            string token = Html.Antiforgery(await get.Content.ReadAsStringAsync());

            if (string.IsNullOrEmpty(token))
            {
                return false;
            }

            HttpResponseMessage post = await client.PostFormAsync(
                origin + "/Account/Login",
                new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", token },
                    { "Email", userName },
                    { "Password", client.Config.Get("TestUserPWD") },
                    { "RememberMe", "false" },
                    { "submitButtonName", "normal_signin" }
                });

            return post.StatusCode == HttpStatusCode.Found
                || post.StatusCode == HttpStatusCode.Redirect
                || post.StatusCode == HttpStatusCode.SeeOther;
        }

        /// <summary>コンテナの管理画面で利用者を作る（ロールは User）</summary>
        /// <param name="containerKey">コンテナの鍵</param>
        /// <param name="userName">利用者名</param>
        /// <param name="email">メアド</param>
        /// <returns>Task</returns>
        internal static async Task CreateUserAsync(string containerKey, string userName, string email)
        {
            using (IdPClient admin = ContainerTargets.Client(containerKey))
            {
                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, userName, email, "User");

                Assert.True(created.StatusCode == HttpStatusCode.Found || created.StatusCode == HttpStatusCode.Redirect,
                    "前提: " + containerKey + " の管理画面で " + userName + " を作れること（HTTP " + (int)created.StatusCode + "）");
            }
        }

        /// <summary>コンテナの管理画面で利用者を消す（後片付け。消せなくても例外にしない）</summary>
        /// <param name="containerKey">コンテナの鍵</param>
        /// <param name="userName">利用者名</param>
        /// <returns>Task</returns>
        internal static async Task DeleteUserAsync(string containerKey, string userName)
        {
            try
            {
                using (IdPClient admin = ContainerTargets.Client(containerKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    await UsersAdmin.DeleteByUserNameAsync(admin, userName);
                }
            }
            catch (Exception)
            {
                // **後片付けの失敗で、テストの結果を変えない**（名前は毎回違う）。
            }
        }

        /// <summary>下流に作らない行が無ければ Skip し、上流 2 のオリジンを返す</summary>
        /// <param name="client">IdPClient（下流）</param>
        /// <param name="syncedKey">作らない行の鍵</param>
        /// <returns>上流 2 のオリジン</returns>
        internal static string SkipIfNotConfigured(IdPClient client, string syncedKey)
        {
            Skip.IfNot(client.Config.Get("IdFederationUpstreams__" + syncedKey + "__create_users") == "false",
                "下流コンテナに、作らない上流の行がありません（compose の IdFederationUpstreams__" + syncedKey + "__*。#633）。");

            string endpoint = client.Config.Get("IdFederationUpstreams__" + IdFederationProvisioningTests.OpenOidcKey + "__authorize_endpoint");

            Skip.If(string.IsNullOrEmpty(endpoint), "下流コンテナに 2 つ目の上流の登録がありません（#292 の段階 1）。");

            return new Uri(endpoint).GetLeftPart(UriPartial.Authority);
        }

        #endregion
    }
}
