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
//* クラス名        ：HybridIdpLdapTests
//* クラス日本語名  ：RT-641.7・.8 LDAP → STS 専用モードの上流 → 下流の通しで、事前に登録した利用者だけが入り、下流でアカウントを変えられない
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
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Issues;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Container
{
    /// <summary>
    /// RT-641.7・.8. ハイブリッド IdP の通し：**LDAP（`ldap`）→ STS 専用モードの上流（`stsldap`）→ 下流のコンテナ（`downstream`）**（#641）。
    /// </summary>
    /// <remarks>
    /// **利用者のストアを LDAP に持つ組織の IdP を上流にし、下流には事前に登録（ID の同期）した利用者だけを入れ、その利用者のアカウントは上流で管理する**筋書き。
    ///
    /// | 下流の行（compose） | 相手 | 印 |
    /// |---|---|---|
    /// | `upstream3_ldap`（OIDC）・`upstream3_ldap_saml2`（SAML2） | `stsldap`（44312） | `create_users=false`（#633）・`email_domains=e2e641.example`（#639・#641） |
    ///
    /// | 段 | すること | 期待 |
    /// |---|---|---|
    /// | (0) | 下流の管理画面の一括取り込み（#640）で、LDAP の利用者 `ldap641` を事前に登録する（パスワードは持たせない） | 取り込める（前の実行で在れば、飛ばす） |
    /// | (1) | 下流に登録していない、同じドメインの LDAP の利用者 `ldap641b` で連携する | 下流にサインインせず、作らない理由の画面 |
    /// | (2) | `ldap641` で、上流（LDAP のパスワード）にサインインして連携する | 下流にサインインし、事前に登録した利用者になる |
    /// | (3) | 同じブラウザで、下流の管理画面のパスワードの設定を開き、送る | どちらも断られる（上流で管理する利用者。#641） |
    /// | (4) | 別のブラウザで、もう一度 `ldap641` で連携する | 同じ利用者で、サインインする |
    ///
    /// - **下流のコンテナは net10.0 版だけ**（上流の行を複数持てるのは、このコンテナだけ。#633 と同じ）。ホストの両版は、STS 専用モードの上流との連携を RT-582.1・.2 で測る
    /// - **下流は `mem` のストアで、テストの間は消えない**ので、**事前に登録した利用者は残す**（2 回目の実行では、取り込みが既に在るとして飛ばす。ほかのテストの利用者とは、ドメインで分かれる）
    /// - **LDAP の利用者のパスワードは、`ldap` のコンテナの環境変数から読む**（`LdapUpstreamTests.UserPassword`）
    /// </remarks>
    public class HybridIdpLdapTests : TargetTestBase
    {
        /// <summary>下流の OIDC の行の鍵</summary>
        private const string OidcKey = "upstream3_ldap";

        /// <summary>下流の SAML2 の行の鍵</summary>
        private const string Saml2Key = "upstream3_ldap_saml2";

        /// <summary>下流に事前に登録する LDAP の利用者</summary>
        private const string Provisioned = "ldap641";

        /// <summary>同じドメインで、下流に登録しない LDAP の利用者</summary>
        private const string NotProvisioned = "ldap641b";

        /// <summary>LDAP の利用者のメアドのドメイン（下流の行の email_domains）</summary>
        private const string Domain = "e2e641.example";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public HybridIdpLdapTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-641.7 LDAP → STS 専用モードの上流 → 下流（OIDC）</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT64107_LDAPの上流からOIDCで事前に登録した利用者だけが入る()
        {
            await this.RunAsync("RT-641.7", "OIDC", HybridIdpLdapTests.OidcKey,
                "OIDC Core 1.0 §3.1 / #633 / #639 / #640 / #641");
        }

        /// <summary>RT-641.8 LDAP → STS 専用モードの上流 → 下流（SAML2）</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT64108_LDAPの上流からSAML2で事前に登録した利用者だけが入る()
        {
            await this.RunAsync("RT-641.8", "SAML2", HybridIdpLdapTests.Saml2Key,
                "SAML Profiles §4.1 / #633 / #639 / #640 / #641");
        }

        /// <summary>(0)〜(4) を回す</summary>
        /// <param name="id">テストの ID</param>
        /// <param name="protocol">OIDC / SAML2</param>
        /// <param name="key">下流の行の鍵</param>
        /// <param name="basis">根拠</param>
        /// <returns>Task</returns>
        private async Task RunAsync(string id, string protocol, string key, string basis)
        {
            string password = LdapUpstreamTests.UserPassword();

            using (IdPClient admin = ContainerTargets.Client(ContainerTargets.DownstreamKey))
            {
                Skip.IfNot(admin.Config.Get("IdFederationUpstreams__" + key + "__create_users") == "false",
                    "下流コンテナに、stsldap を指す作らない行がありません（compose の IdFederationUpstreams__" + key + "__*。#641）。");

                string endpoint = admin.Config.Get("IdFederationUpstreams__" + HybridIdpLdapTests.OidcKey + "__authorize_endpoint");
                string origin = new Uri(endpoint).GetLeftPart(UriPartial.Authority);

                //  **stsldap が起動していなければ Skip する**（設定を読むだけ）
                ContainerTargets.Target(ContainerTargets.StsLdapKey);

                TestReport r = this.Report(id,
                    "**LDAP → STS 専用モードの上流 → 下流（" + protocol + "）の通しで、下流に事前に登録した LDAP の利用者だけが入り、その利用者は下流でアカウントを変えられない**",
                    "**利用者のストアを LDAP に持つ組織の IdP を上流にしたハイブリッド IdP**（#641）。"
                    + "**上流は LDAP で利用者を引いてパスワードを bind で確かめ（#595）、下流は作らない行（#633）で事前に登録した利用者（#640）にだけメアドで結び付け、"
                    + "そのドメイン（email_domains）の利用者には、下流でアカウントを作る・変える操作をさせない（#639・#641）**",
                    basis);

                r.Target(admin.Target.DisplayName + " ← " + origin + "（STS 専用モード。LDAP）の " + key + " の行");

                Assert.Contains(HybridIdpLdapTests.Domain, admin.Config.Get("IdFederationUpstreams__" + key + "__email_domains") ?? "");

                r.Step("(0) 下流の管理画面の一括取り込みで、LDAP の利用者 " + HybridIdpLdapTests.Provisioned + " を事前に登録する（前の実行で在れば飛ばす）");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                Dictionary<int, (bool Created, string Outcome)> imported = await UsersImportTests.ImportAsync(admin,
                    HybridIdpLdapTests.Provisioned + "," + HybridIdpLdapTests.EmailOf(HybridIdpLdapTests.Provisioned));

                Assert.True(imported.ContainsKey(1), "前提: 取り込みの結果に 1 行目があること");
                r.Observe("取り込みの結果", imported[1].Created ? "作った" : imported[1].Outcome);

                r.Step("(1) 下流に登録していない、同じドメインの LDAP の利用者（" + HybridIdpLdapTests.NotProvisioned + "）で連携する");

                using (IdPClient refused = ContainerTargets.Client(ContainerTargets.DownstreamKey))
                {
                    IdFederationProvisioningTests.Outcome outcome = await HybridIdpLdapTests.FederateAsync(
                        refused, protocol, origin, HybridIdpLdapTests.NotProvisioned, password, key);

                    r.Verify("500 にしない", outcome.StatusCode != 500, "500 でない", "HTTP " + outcome.StatusCode);
                    r.Verify("下流にサインインしない", !outcome.SignedIn,
                        "サインインしない", outcome.SignedIn ? "**サインインした**" : "サインインしない");
                    r.Verify("作らない理由の画面を出す", IdFederationProvisioningTests.ShowsSignupDisabled(outcome.Body),
                        "ExternalLoginSignupDisabled の文面",
                        IdFederationProvisioningTests.ShowsSignupDisabled(outcome.Body) ? "出た" : "**出ない**");
                }

                r.Step("(2) " + HybridIdpLdapTests.Provisioned + " で、上流に LDAP のパスワードでサインインして連携する");

                using (IdPClient first = ContainerTargets.Client(ContainerTargets.DownstreamKey))
                {
                    IdFederationProvisioningTests.Outcome outcome = await HybridIdpLdapTests.FederateAsync(
                        first, protocol, origin, HybridIdpLdapTests.Provisioned, password, key);

                    r.Verify("下流にサインインする", outcome.SignedIn,
                        "サインインする", outcome.SignedIn ? "サインインした" : "**サインインしない**（HTTP " + outcome.StatusCode + "）");
                    r.VerifyEqual("サインインしたのは、事前に登録した利用者（メアドで結び付いた）",
                        HybridIdpLdapTests.EmailOf(HybridIdpLdapTests.Provisioned), outcome.SignedInEmail);

                    r.Step("(3) 同じブラウザで、下流の管理画面のパスワードの設定（GET /Manage/SetPassword）を開く");

                    HttpResponseMessage setPassword = await first.GetAsync("/Manage/SetPassword");
                    string location = setPassword.Headers.Location == null ? "" : setPassword.Headers.Location.ToString();

                    r.Verify("上流で管理する利用者なので、断って管理画面の先頭へ戻す", location.Contains("AccountChangeOnlyByIdFederation"),
                        "/Manage/Index?Message=AccountChangeOnlyByIdFederation", "HTTP " + (int)setPassword.StatusCode + " " + location);

                    r.Step("(3') 同じブラウザで、パスワードを決める送信（POST /Manage/SetPassword）を送る");

                    string token = Html.Antiforgery(await first.GetStringAsync("/Manage/Index"));
                    HttpResponseMessage posted = await first.PostFormAsync("/Manage/SetPassword", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", token },
                        { "NewPassword", password + "64107" },
                        { "ConfirmPassword", password + "64107" }
                    });
                    string postedLocation = posted.Headers.Location == null ? "" : posted.Headers.Location.ToString();

                    r.Verify("送信も断る（下流にパスワードを作らない）", postedLocation.Contains("AccountChangeOnlyByIdFederation"),
                        "/Manage/Index?Message=AccountChangeOnlyByIdFederation", "HTTP " + (int)posted.StatusCode + " " + postedLocation);
                }

                r.Step("(4) 別のブラウザで、もう一度 " + HybridIdpLdapTests.Provisioned + " で連携する");

                using (IdPClient second = ContainerTargets.Client(ContainerTargets.DownstreamKey))
                {
                    IdFederationProvisioningTests.Outcome outcome = await HybridIdpLdapTests.FederateAsync(
                        second, protocol, origin, HybridIdpLdapTests.Provisioned, password, key);

                    r.Verify("結び付いた後も、同じ利用者でサインインする",
                        outcome.SignedIn && outcome.SignedInEmail == HybridIdpLdapTests.EmailOf(HybridIdpLdapTests.Provisioned),
                        "サインインする（同じメアド）", outcome.SignedIn ? (outcome.SignedInEmail == HybridIdpLdapTests.EmailOf(HybridIdpLdapTests.Provisioned) ? "同じ" : "**別の利用者**") : "**サインインしない**");
                }

                r.Done();
            }
        }

        #region 部品

        /// <summary>LDAP の利用者のメアド（`container/E2E/ldap/entrypoint.sh` の種）</summary>
        /// <param name="uid">利用者名</param>
        /// <returns>メアド</returns>
        private static string EmailOf(string uid)
        {
            return uid + "@" + HybridIdpLdapTests.Domain;
        }

        /// <summary>上流（stsldap）に LDAP の利用者でサインインし、下流で指した行で連携する</summary>
        /// <param name="client">IdPClient（下流のブラウザ。上流の Cookie も持つ）</param>
        /// <param name="protocol">OIDC / SAML2</param>
        /// <param name="origin">上流のオリジン</param>
        /// <param name="uid">LDAP の利用者名</param>
        /// <param name="password">LDAP のパスワード</param>
        /// <param name="key">下流の行の鍵</param>
        /// <returns>結果</returns>
        private static async Task<IdFederationProvisioningTests.Outcome> FederateAsync(
            IdPClient client, string protocol, string origin, string uid, string password, string key)
        {
            HttpResponseMessage get = await client.GetAsync(origin + "/Account/Login");
            HttpResponseMessage post = await client.PostFormAsync(origin + "/Account/Login", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(await get.Content.ReadAsStringAsync()) },
                { "Email", uid },
                { "Password", password },
                { "RememberMe", "false" },
                { "submitButtonName", "normal_signin" }
            });

            Assert.True(post.StatusCode == HttpStatusCode.Found || post.StatusCode == HttpStatusCode.Redirect
                || post.StatusCode == HttpStatusCode.SeeOther, "前提: 上流（stsldap）に " + uid + " でサインインできること");

            IdFederationProvisioningTests.Outcome outcome = new IdFederationProvisioningTests.Outcome();

            if (protocol == "SAML2")
            {
                Saml2FederationResult fed = await Saml2Federation.FederateAsync(client, key);

                Assert.True(!string.IsNullOrEmpty(fed.AcsUrl), "前提: 上流が応答を返すこと（着いた先: " + fed.LandedOn + "）");

                outcome.StatusCode = (int)fed.AcsStatusCode;
                outcome.Body = fed.AcsBody ?? "";
            }
            else
            {
                FederationResult fed = await IdFederation.FederateAsync(client, "", key);

                Assert.True(fed.Authorized, "前提: 上流が認可コードを返すこと");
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

        #endregion
    }
}
