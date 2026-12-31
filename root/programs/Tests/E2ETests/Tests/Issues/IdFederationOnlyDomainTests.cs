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
//* クラス名        ：IdFederationOnlyDomainTests
//* クラス日本語名  ：RT-639.1・.2・.6 ID 連携だけでサインインさせるメアドのドメイン（両版のサイト）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#639）
//*  2026/12/31  玄人 幸道         ROPC の部品を internal にした（#642 で使う。振る舞いは変えていない）
//**********************************************************************************

using System;
using System.Collections.Generic;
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
    /// RT-639.1・.2・.6 **上流の登録の `email_domains` に入るドメインのメアドの利用者は、ID 連携でだけサインインできる**（#639）。
    /// </summary>
    /// <remarks>
    /// **以前は、事前に登録した利用者が下流でパスワードを決めれば、上流を通らずに下流へサインインでき、上流の側の認証（2FA・無効化）が効かなかった。**
    ///
    /// **両版のサイトは、単数キーの上流（既定の上流。44301）に `IdFederationEmailDomains=e2e639.example` を持つ**（`test.ps1`）。
    /// **テスト専用のドメイン**なので、ほかのテストの利用者（`@example.com`）には効かない。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | `RT-639.1` | そのドメインの利用者は、正しいパスワードでもサインインできず、理由が出る。誤ったパスワードには理由を出さない。ROPC は `invalid_grant`。対照に、ほかのドメインの利用者は同じパスワードで入れる |
    /// | `RT-639.2` | そのドメインの上流の利用者は、そのドメインを書いた上流（既定の上流）からの ID 連携（OIDC・SAML2）では入れる |
    /// | `RT-639.6` | そのドメインの利用者は、利用者の管理画面でパスワードを決めても、メアドをドメインの外へ変えられない。ほかのドメインの利用者は、メアドをそのドメインへ変えられない（ほかのドメインへは変えられる） |
    ///
    /// **パスキーは `RT-639.3`**（ブラウザ。net10.0 版だけ）、**ほかの上流からの ID 連携は `RT-639.4`・`.5`**（下流のコンテナ。上流の行が複数要る）。
    /// **外部ログイン（ソーシャル）は、E2E に相手が無いので単体テスト（`IdFederationEmailDomainsTests`）で判定だけを測る。**
    /// </remarks>
    public class IdFederationOnlyDomainTests : TargetTestBase
    {
        /// <summary>テスト専用のドメイン（`test.ps1` の `IdFederationEmailDomains`）</summary>
        internal const string Domain = "e2e639.example";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationOnlyDomainTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-639.1 そのドメインの利用者は、パスワードのサインインと ROPC で断られる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63901_ID連携だけのドメインの利用者はパスワードとROPCで断られる(string targetKey)
        {
            IdFederationOnlyDomainTests.SkipIfNotConfigured();

            TestReport r = this.Report("RT-639.1",
                "ID 連携だけでサインインさせるドメインの利用者は、正しいパスワードでもサインインできず（理由が出る）、ROPC でも断られる",
                "**上流の側の認証（2FA・無効化）を、下流のパスワードで越えさせない**（#639）。"
                + "**以前は、事前に登録した利用者が下流でパスワードを決めれば、上流を通らずに入れた。**"
                + "**理由は、パスワードが合ったときだけ出す**（誤ったパスワードには今と同じ応答。利用者の有無とドメインの対象を、パスワード無しで見分けさせない。#294）。"
                + "**ROPC は誤パスワードと同じ invalid_grant**（#443）。",
                "設計：AccountLink.MaySignInWithoutIdFederation の remarks / #639");

            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6391_", IdFederationOnlyDomainTests.Domain))
            await using (ThrowawayUser control = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6391c_"))
            {
                string password = TestEnv.Target(targetKey).Config.Get("TestUserPWD");

                r.Target("POST /Account/Login・POST /token（grant_type=password。使い捨ての利用者 " + user.Email + "）");

                r.Step("(1) 正しいパスワードでサインインする");

                using (IdPClient client = this.Client(targetKey))
                {
                    HttpResponseMessage post = await AccountFlowTests.PostLoginAsync(client, user.UserName, password);
                    string body = await post.Content.ReadAsStringAsync();

                    r.Verify("サインインしない（リダイレクトしない）", post.StatusCode == HttpStatusCode.OK,
                        "HTTP 200（サインインの画面）", "HTTP " + (int)post.StatusCode);
                    r.Verify("ID 連携でサインインするよう、理由を出す", IdFederationOnlyDomainTests.ShowsReason(body),
                        "SignInOnlyByIdFederation の文面", IdFederationOnlyDomainTests.ShowsReason(body) ? "出た" : "**出ない**");

                    bool signedIn = await Saml2Federation.IsSignedInAsync(client);

                    r.Verify("保護された画面が開かない", !signedIn,
                        "サインインの画面へ戻る", signedIn ? "**開いた**" : "戻った");
                }

                r.Step("(2) 誤ったパスワードでサインインする（理由を出さない）");

                using (IdPClient client = this.Client(targetKey))
                {
                    HttpResponseMessage post = await AccountFlowTests.PostLoginAsync(client, user.UserName, password + "x");
                    string body = await post.Content.ReadAsStringAsync();

                    r.Verify("誤ったパスワードには、理由を出さない（今と同じ応答）", !IdFederationOnlyDomainTests.ShowsReason(body),
                        "出さない", IdFederationOnlyDomainTests.ShowsReason(body) ? "**出た**" : "出さない");
                }

                r.Step("(3) 対照：ほかのドメインの利用者は、同じパスワードでサインインできる");

                using (IdPClient client = this.Client(targetKey))
                {
                    HttpResponseMessage post = await AccountFlowTests.PostLoginAsync(client, control.UserName, password);

                    r.Verify("ほかのドメインの利用者はサインインする", IdFederationOnlyDomainTests.IsRedirect(post),
                        "リダイレクト（サインインした）", "HTTP " + (int)post.StatusCode);
                }

                r.Step("(4) ROPC（grant_type=password）で、正しいパスワードを送る（ROPC が無効な配備では測らない）");

                using (IdPClient client = this.Client(targetKey))
                {
                    if (await IdFederationOnlyDomainTests.SupportsGrantTypeAsync(client, "password"))
                    {
                        ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                        JsonResponse refused = await IdFederationOnlyDomainTests.PasswordGrantAsync(client, reg, user.UserName, password);
                        JsonResponse allowed = await IdFederationOnlyDomainTests.PasswordGrantAsync(client, reg, control.UserName, password);

                        r.VerifyEqual("ROPC は invalid_grant で断る", "invalid_grant", refused.Error ?? "(なし)");
                        r.Verify("ROPC は access_token を出さない", string.IsNullOrEmpty(refused.AccessToken),
                            "出さない", string.IsNullOrEmpty(refused.AccessToken) ? "出さない" : "**出た**");
                        r.Verify("対照：ほかのドメインの利用者には access_token を出す", !string.IsNullOrEmpty(allowed.AccessToken),
                            "出る", string.IsNullOrEmpty(allowed.AccessToken) ? "**出ない（error=" + (allowed.Error ?? "なし") + "）**" : "出た");
                    }
                    else
                    {
                        r.Note("この配備は grant_type=password を広告していないので、ROPC は測らない。");
                    }
                }
            }

            r.Done();
        }

        /// <summary>RT-639.2 そのドメインの上流の利用者は、既定の上流からの ID 連携（OIDC・SAML2）で入れる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63902_ID連携だけのドメインの利用者はそのドメインを書いた上流からのID連携で入れる(string targetKey)
        {
            IdFederationOnlyDomainTests.SkipIfNotConfigured();

            string upstream;

            using (IdPClient probe = this.Client(targetKey))
            {
                upstream = await IdFederation.SkipIfUpstreamIsDownAsync(probe);
            }

            TestReport r = this.Report("RT-639.2",
                "ID 連携だけでサインインさせるドメインの利用者は、そのドメインを書いた上流（既定の上流）からの ID 連携（OIDC・SAML2）でサインインできる",
                "**ドメインを書いた上流からの ID 連携は、今のまま通す**（#639）。**断るのは、ID 連携を伴わないサインインと、ほかの上流からの ID 連携だけ。**",
                "設計：AccountLink.MaySignInByIdFederation の remarks / #639");

            r.Target(TestEnv.Target(targetKey).DisplayName + " ← 上流 " + upstream + "（単数キーの上流。IdFederationEmailDomains=" + IdFederationOnlyDomainTests.Domain + "）");

            string userName = "e2e639u" + Guid.NewGuid().ToString("N").Substring(0, 8);
            string email = userName + "@" + IdFederationOnlyDomainTests.Domain;

            try
            {
                r.Step("(0) 上流の管理画面で、そのドメインの上流の利用者を作る");

                await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.UpstreamKey, userName, email);

                r.Step("(1) OIDC の ID 連携でサインインする（下流に居ないので、作って入る）");

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await IdFederationProvisioningTests.SignInUpstreamAsync(client, upstream, userName),
                        "前提: 上流に " + userName + " でサインインできること");

                    FederationResult fed = await IdFederation.FederateAsync(client, "");

                    Assert.True(fed.Authorized, "前提: 上流が認可コードを返すこと");

                    bool signedIn = await Saml2Federation.IsSignedInAsync(client);

                    r.Verify("OIDC の ID 連携でサインインする", signedIn,
                        "サインインする", signedIn ? "サインインした" : "**サインインしない**");
                    r.VerifyEqual("サインインしたのは、そのドメインのメアドの利用者", email,
                        signedIn ? await Saml2Federation.SignedInEmailAsync(client) : "");
                }

                r.Step("(2) SAML2 の ID 連携でサインインする（同じ上流。結び付いた利用者で入る）");

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await IdFederationProvisioningTests.SignInUpstreamAsync(client, upstream, userName),
                        "前提: 上流に " + userName + " でサインインできること");

                    Saml2FederationResult fed = await Saml2Federation.FederateAsync(client);

                    Assert.True(!string.IsNullOrEmpty(fed.AcsUrl), "前提: 上流が応答を返すこと（着いた先: " + fed.LandedOn + "）");

                    bool signedIn = await Saml2Federation.IsSignedInAsync(client);

                    r.Verify("SAML2 の ID 連携でサインインする", signedIn,
                        "サインインする", signedIn ? "サインインした" : "**サインインしない**（HTTP " + (int)fed.AcsStatusCode + "）");
                }
            }
            finally
            {
                await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.UpstreamKey, userName);

                try
                {
                    using (IdPClient admin = this.Client(targetKey))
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

            r.Done();
        }

        /// <summary>RT-639.6 利用者の管理画面で、メアドを ID 連携だけのドメインへ・から変えられない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63906_ID連携だけのドメインへもドメインからもメアドを変えられない(string targetKey)
        {
            IdFederationOnlyDomainTests.SkipIfNotConfigured();

            string upstream;

            using (IdPClient probe = this.Client(targetKey))
            {
                upstream = await IdFederation.SkipIfUpstreamIsDownAsync(probe);
            }

            TestReport r = this.Report("RT-639.6",
                "利用者の管理画面で、メアドを ID 連携だけでサインインさせるドメインの外へも、そのドメインの中へも変えられない",
                "**ドメインの外へ変えると、本人が自分を制限から外せる**（パスワードを決めてから変えれば、上流で無効にされた後も、パスワードで入れる）。"
                + "**ドメインの中へ変える向きも断る**（そのドメインの利用者は上流で管理する）。**ほかのドメインどうしの変更は今のまま**（#639。別モデルのレビューで見つかった）。",
                "設計：AccountLink.MayChangeEmail の remarks / #639");

            r.Target("POST /Manage/SetPassword・POST /Manage/ChangeEmail（" + TestEnv.Target(targetKey).DisplayName + "）");

            string userName = "e2e639m" + Guid.NewGuid().ToString("N").Substring(0, 8);
            string email = userName + "@" + IdFederationOnlyDomainTests.Domain;
            string password = TestEnv.Target(targetKey).Config.Get("TestUserPWD");

            try
            {
                r.Step("(1) そのドメインの上流の利用者で、ID 連携でサインインする（下流に作る）");

                await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.UpstreamKey, userName, email);

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await IdFederationProvisioningTests.SignInUpstreamAsync(client, upstream, userName),
                        "前提: 上流に " + userName + " でサインインできること");

                    FederationResult fed = await IdFederation.FederateAsync(client, "");

                    Assert.True(fed.Authorized && await Saml2Federation.IsSignedInAsync(client),
                        "前提: ID 連携でサインインできること");

                    r.Step("(2) 利用者の管理画面で、パスワードを決める");

                    string setHtml = await client.GetStringAsync("/Manage/SetPassword");
                    HttpResponseMessage set = await client.PostFormAsync("/Manage/SetPassword", new Dictionary<string, string>()
                    {
                        { "__RequestVerificationToken", Html.Antiforgery(setHtml) },
                        { "NewPassword", password },
                        { "ConfirmPassword", password }
                    });

                    Assert.True(IdFederationOnlyDomainTests.IsRedirect(set)
                        && (set.Headers.Location?.ToString() ?? "").Contains("SetPasswordSuccess"),
                        "前提: パスワードを決められること（HTTP " + (int)set.StatusCode + " " + set.Headers.Location + "）");

                    r.Step("(3) 今のパスワードを入れて、メアドをドメインの外（@example.com）へ変える");

                    string body = await (await IdFederationOnlyDomainTests.PostChangeEmailAsync(client, userName + "@example.com", password))
                        .Content.ReadAsStringAsync();

                    r.Verify("ドメインの外へは変えさせない（理由を出す）", IdFederationOnlyDomainTests.ShowsEmailChangeRefusal(body),
                        "EmailChangeOnlyByIdFederation の文面", IdFederationOnlyDomainTests.ShowsEmailChangeRefusal(body) ? "出た" : "**出ない（変更を受けた）**");
                }

                r.Step("(4) ほかのドメインの利用者は、メアドをそのドメインへは変えられず、ほかのドメインへは変えられる（対照）");

                await using (ThrowawayUser other = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt6396_"))
                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await client.TrySignInAsync(other.UserName, password), "前提: 作った利用者でサインインできること");

                    string into = await (await IdFederationOnlyDomainTests.PostChangeEmailAsync(client, other.UserName + "@" + IdFederationOnlyDomainTests.Domain, password))
                        .Content.ReadAsStringAsync();

                    r.Verify("そのドメインへは変えさせない（理由を出す）", IdFederationOnlyDomainTests.ShowsEmailChangeRefusal(into),
                        "EmailChangeOnlyByIdFederation の文面", IdFederationOnlyDomainTests.ShowsEmailChangeRefusal(into) ? "出た" : "**出ない（変更を受けた）**");

                    string elsewhere = await (await IdFederationOnlyDomainTests.PostChangeEmailAsync(client, other.UserName + "@example.org", password))
                        .Content.ReadAsStringAsync();

                    r.Verify("対照：ほかのドメインへは、今のまま変えられる（理由を出さない）", !IdFederationOnlyDomainTests.ShowsEmailChangeRefusal(elsewhere),
                        "出さない", IdFederationOnlyDomainTests.ShowsEmailChangeRefusal(elsewhere) ? "**出た**" : "出さない");
                }
            }
            finally
            {
                await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.UpstreamKey, userName);

                try
                {
                    using (IdPClient admin = this.Client(targetKey))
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

            r.Done();
        }

        #region 部品

        /// <summary>メアドの変更を送る</summary>
        /// <param name="client">IdPClient（サインイン済み）</param>
        /// <param name="newEmail">変更先のメアド</param>
        /// <param name="password">今のパスワード</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostChangeEmailAsync(IdPClient client, string newEmail, string password)
        {
            string html = await client.GetStringAsync("/Manage/ChangeEmail");

            Assert.False(string.IsNullOrEmpty(html), "前提: /Manage/ChangeEmail が開くこと");

            return await client.PostFormAsync("/Manage/ChangeEmail", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(html) },
                { "Email", newEmail },
                { "ConfirmEmail", newEmail },
                { "Password", password }
            });
        }

        /// <summary>メアドの変更を断った理由の文面か（英語・日本語のどちらか）</summary>
        /// <param name="body">画面</param>
        /// <returns>そうなら true</returns>
        private static bool ShowsEmailChangeRefusal(string body)
        {
            string text = WebUtility.HtmlDecode(body ?? "");

            return text.Contains("cannot be changed to or from a domain that signs in only through ID federation")
                || text.Contains("メール アドレスを変えることはできません");
        }

        /// <summary>テスト専用のドメインが設定に無ければ Skip する</summary>
        internal static void SkipIfNotConfigured()
        {
            string domains = Environment.GetEnvironmentVariable("IdFederationEmailDomains") ?? "";

            Skip.IfNot(domains.Contains(IdFederationOnlyDomainTests.Domain),
                "IdFederationEmailDomains に " + IdFederationOnlyDomainTests.Domain + " がありません（test.ps1 -Launch が環境変数で渡します。#639）。");
        }

        /// <summary>ID 連携でサインインするよう求める理由の画面・文面か（英語・日本語のどちらか）</summary>
        /// <param name="body">画面</param>
        /// <returns>そうなら true</returns>
        internal static bool ShowsReason(string body)
        {
            string text = WebUtility.HtmlDecode(body ?? "");

            return text.Contains("signs in only through ID federation")
                || text.Contains("ID 連携でだけサインインできます");
        }

        /// <summary>リダイレクトか</summary>
        /// <param name="res">応答</param>
        /// <returns>リダイレクトなら true</returns>
        private static bool IsRedirect(HttpResponseMessage res)
        {
            return res.StatusCode == HttpStatusCode.Found
                || res.StatusCode == HttpStatusCode.Redirect
                || res.StatusCode == HttpStatusCode.SeeOther;
        }

        /// <summary>grant_type を Discovery で広告しているか</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="grantType">grant_type</param>
        /// <returns>広告していれば true</returns>
        internal static async Task<bool> SupportsGrantTypeAsync(IdPClient client, string grantType)
        {
            try
            {
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, grantType);
                return true;
            }
            catch (SkipException)
            {
                return false;
            }
        }

        /// <summary>ROPC の要求を送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアントの登録</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード</param>
        /// <returns>応答</returns>
        internal static Task<JsonResponse> PasswordGrantAsync(
            IdPClient client, ClientRegistration reg, string userName, string password)
        {
            return client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "password" },
                { "username", userName },
                { "password", password },
                { "scope", "email" },
                { "client_id", reg.ClientId },
                { "client_secret", reg.ClientSecret }
            });
        }

        #endregion
    }
}
