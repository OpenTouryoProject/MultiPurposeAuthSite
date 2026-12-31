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
//* クラス名        ：UnconfirmedAccountLinkTests
//* クラス日本語名  ：RT-642.1・.2 メアドが未確認の利用者に結び付けない・ROPC で断る（両版のサイト）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#642）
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
    /// RT-642.1・.2 **メアドが未確認の利用者は、メアドの持ち主が作ったとは限らない**（#642）。
    /// </summary>
    /// <remarks>
    /// **サインアップは、メアドの確認の前に利用者を作り、パスワードを決めさせる。**
    ///
    /// | | 測ること |
    /// |---|---|
    /// | `RT-642.1` | 外部 ID（ID 連携の OIDC・SAML2）は、同じメアドの、メアドが未確認の利用者に結び付けず、理由の画面を出す |
    /// | `RT-642.2` | ROPC は、メアドが未確認の利用者を `invalid_grant` で断る（画面のサインインとそろえる） |
    ///
    /// **外部ログイン（ソーシャル）は、E2E に相手が無いので、単体テスト（`AccountLinkConfirmedEmailTests`）で判定だけを測る。**
    /// </remarks>
    public class UnconfirmedAccountLinkTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UnconfirmedAccountLinkTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-642.1 ID 連携は、メアドが未確認の利用者に結び付けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64201_ID連携はメアドが未確認の利用者に結び付けない(string targetKey)
        {
            string upstream;

            using (IdPClient probe = this.Client(targetKey))
            {
                upstream = await IdFederation.SkipIfUpstreamIsDownAsync(probe);
            }

            TestReport r = this.Report("RT-642.1",
                "外部 ID（ID 連携の OIDC・SAML2）は、同じメアドの、メアドが未確認の利用者に結び付けず、理由の画面を出す",
                "**未確認の利用者は、メアドの持ち主が作ったとは限らない**（サインアップは、確認の前にパスワードを決めさせる）（#642）。"
                + "**以前は、上流が検証済みと言えば、未確認の利用者にも結び付けてサインインさせた。**"
                + "**設定（RequireVerifiedEmailForAccountLinking）によらず断る。**",
                "設計：AccountLink.CheckLinkToExistingUser のコメント / #642");

            r.Target(TestEnv.Target(targetKey).DisplayName + " ← 上流 " + upstream + "（単数キーの上流）");

            string suffix = Guid.NewGuid().ToString("N").Substring(0, 8);
            string upstreamUser = "e2e642u" + suffix;
            string localUser = "e2e642l" + suffix;
            string email = "e2e642" + suffix + "@example.com";

            try
            {
                r.Step("(0) 上流の管理画面で上流の利用者を作り、下流で同じメアドでサインアップする（メアドは未確認）");

                await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.UpstreamKey, upstreamUser, email);

                using (IdPClient client = this.Client(targetKey))
                {
                    HttpResponseMessage signup = await UnconfirmedAccountLinkTests.PostRegisterAsync(client, localUser, email);

                    Assert.True(signup.StatusCode == HttpStatusCode.OK,
                        "前提: 下流で " + email + " でサインアップできること（HTTP " + (int)signup.StatusCode + "）");
                }

                r.Step("(1) OIDC の ID 連携でサインインする");

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await IdFederationProvisioningTests.SignInUpstreamAsync(client, upstream, upstreamUser),
                        "前提: 上流に " + upstreamUser + " でサインインできること");

                    FederationResult fed = await IdFederation.FederateAsync(client, "");

                    Assert.True(fed.Authorized, "前提: 上流が認可コードを返すこと");
                    Assert.True(fed.Callback != null, "前提: 下流の戻りの口へ送れること");

                    string body = fed.Callback.Headers.Location == null ? await fed.Callback.Content.ReadAsStringAsync() : "";
                    bool signedIn = await Saml2Federation.IsSignedInAsync(client);

                    r.Verify("サインインしない", !signedIn, "サインインしない", signedIn ? "**サインインした**" : "サインインしない");
                    r.Verify("結び付けない理由を出す", UnconfirmedAccountLinkTests.ShowsReason(body),
                        "ExternalLoginNeedsConfirmedLocalEmail の文面", UnconfirmedAccountLinkTests.ShowsReason(body) ? "出た" : "**出ない**");
                }

                r.Step("(2) SAML2 の ID 連携でサインインする");

                using (IdPClient client = this.Client(targetKey))
                {
                    Assert.True(await IdFederationProvisioningTests.SignInUpstreamAsync(client, upstream, upstreamUser),
                        "前提: 上流に " + upstreamUser + " でサインインできること");

                    Saml2FederationResult fed = await Saml2Federation.FederateAsync(client);

                    Assert.True(!string.IsNullOrEmpty(fed.AcsUrl), "前提: 上流が応答を返すこと（着いた先: " + fed.LandedOn + "）");

                    bool signedIn = await Saml2Federation.IsSignedInAsync(client);

                    r.Verify("サインインしない", !signedIn, "サインインしない", signedIn ? "**サインインした**" : "サインインしない");
                    r.Verify("結び付けない理由を出す", UnconfirmedAccountLinkTests.ShowsReason(fed.AcsBody),
                        "ExternalLoginNeedsConfirmedLocalEmail の文面", UnconfirmedAccountLinkTests.ShowsReason(fed.AcsBody) ? "出た" : "**出ない**");
                }

                r.Step("(3) サインアップした利用者は残り、上流の利用者の名前の利用者は作られていない");

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();

                    string index = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();

                    r.Verify("サインアップした利用者は残る", UsersAdmin.FindId(index, localUser) != null,
                        "在る", UsersAdmin.FindId(index, localUser) != null ? "在る" : "**無い**");
                    r.Verify("上流の利用者の名前で、別の利用者を作らない", UsersAdmin.FindId(index, upstreamUser) == null,
                        "無い", UsersAdmin.FindId(index, upstreamUser) == null ? "無い" : "**在る**");
                }
            }
            finally
            {
                await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.UpstreamKey, upstreamUser);
                await UnconfirmedAccountLinkTests.DeleteLocalUserAsync(this, targetKey, localUser);
                await UnconfirmedAccountLinkTests.DeleteLocalUserAsync(this, targetKey, upstreamUser);
            }

            r.Done();
        }

        /// <summary>RT-642.2 ROPC は、メアドが未確認の利用者を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64202_ROPCはメアドが未確認の利用者を断る(string targetKey)
        {
            TestReport r = this.Report("RT-642.2",
                "ROPC（grant_type=password）は、メアドが未確認の利用者に、正しいパスワードでもトークンを出さない",
                "**画面のサインインは、未確認の利用者を入れない**（確認のメールを送り直す）。**ROPC だけが入れると、強さがそろわない**（#642）。"
                + "**以前は、未確認の利用者にもトークンを出した。** **応答は誤パスワードと同じ invalid_grant**（#443）。",
                "設計：CmnEndpoints.GrantResourceOwnerCredentials のコメント / #642");

            string localUser = "e2e642r" + Guid.NewGuid().ToString("N").Substring(0, 8);
            string email = localUser + "@example.com";

            r.Target("POST /token（grant_type=password。サインアップした利用者 " + email + "）");

            try
            {
                using (IdPClient client = this.Client(targetKey))
                {
                    Skip.IfNot(await IdFederationOnlyDomainTests.SupportsGrantTypeAsync(client, "password"),
                        "この配備は grant_type=password を広告していません。");

                    r.Step("(0) サインアップする（メアドは未確認）");

                    HttpResponseMessage signup = await UnconfirmedAccountLinkTests.PostRegisterAsync(client, localUser, email);

                    Assert.True(signup.StatusCode == HttpStatusCode.OK,
                        "前提: " + email + " でサインアップできること（HTTP " + (int)signup.StatusCode + "）");

                    r.Step("(1) ROPC で、サインアップで決めたパスワードを送る");

                    ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                    JsonResponse refused = await IdFederationOnlyDomainTests.PasswordGrantAsync(
                        client, reg, localUser, client.Config.Get("TestUserPWD"));

                    r.VerifyEqual("ROPC は invalid_grant で断る", "invalid_grant", refused.Error ?? "(なし)");
                    r.Verify("ROPC は access_token を出さない", string.IsNullOrEmpty(refused.AccessToken),
                        "出さない", string.IsNullOrEmpty(refused.AccessToken) ? "出さない" : "**出た**");
                }
            }
            finally
            {
                await UnconfirmedAccountLinkTests.DeleteLocalUserAsync(this, targetKey, localUser);
            }

            r.Done();
        }

        #region 部品

        /// <summary>サインアップを送る（画面を開いて送る。パスワードはテストの利用者と同じ）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="userName">利用者名</param>
        /// <param name="email">メアド</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostRegisterAsync(IdPClient client, string userName, string email)
        {
            HttpResponseMessage get = await client.GetAsync("/Account/Register");
            string formBody = await get.Content.ReadAsStringAsync();

            Skip.IfNot(get.StatusCode == HttpStatusCode.OK && Html.HasField(formBody, "ConfirmPassword"),
                "サインアップ画面が開きません（EnableSignupProcess を確認）。");

            string password = client.Config.Get("TestUserPWD");

            return await client.PostFormAsync("/Account/Register", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(formBody) },
                { "Name", userName },
                { "Email", email },
                { "Password", password },
                { "ConfirmPassword", password }
            });
        }

        /// <summary>結び付けない理由の画面か（英語・日本語のどちらか）</summary>
        /// <param name="body">画面</param>
        /// <returns>そうなら true</returns>
        private static bool ShowsReason(string body)
        {
            string text = WebUtility.HtmlDecode(body ?? "");

            return text.Contains("has not confirmed its e-mail address")
                || text.Contains("メール アドレスの確認が済んでいない");
        }

        /// <summary>サイトの管理画面で利用者を消す（後片付け。消せなくても例外にしない）</summary>
        /// <param name="test">テスト</param>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="userName">利用者名</param>
        /// <returns>Task</returns>
        private static async Task DeleteLocalUserAsync(UnconfirmedAccountLinkTests test, string targetKey, string userName)
        {
            try
            {
                using (IdPClient admin = test.Client(targetKey))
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

        #endregion
    }
}
