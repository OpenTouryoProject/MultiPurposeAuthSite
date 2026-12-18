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
//* クラス名        ：IdFederationTwoFactorTests
//* クラス日本語名  ：RT-562 ID 連携でも、2FA を有効にした利用者は 2FA を通り、メアドで自動に結び付かない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#562）
//*  2026/12/18  玄人 幸道         /Account/Logout は POST だけでサインアウトするので、SignOutAsync で POST する（#568）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-562 ID 連携（OIDC・SAML2）でも、2FA を有効にした利用者は MPAS の 2FA を通り、メアドで自動に結び付かない。
    /// </summary>
    /// <remarks>
    /// **以前は、ID 連携と外部ログインのサインインが 2FA を通らなかった**（net10.0 は `bypassTwoFactor: true`）。
    /// **上流が検証済みとしたメアドで既存の利用者に自動で結び付く**（#140）ので、**2FA を有効にした利用者にも、上流のサインインだけで入れた。**
    /// **net48 版は、結び付けのサインインで 2FA の印（ブラウザ記憶）も出し、そのブラウザでは後のパスワードのサインインでも 2FA を求めなかった**（#562。OWASP ASVS 5.0.0 6.3.4）。
    ///
    /// 決めたこと（人の判断）：
    /// - **2FA を有効にした利用者は、ID 連携でも MPAS の 2FA を通る**（上流の `amr`・`acr` では省かない）
    /// - **2FA を有効にした利用者には、メアドで自動に結び付けない**（理由の画面を出す。本人はパスワードと 2FA でサインインし、[ログインの管理] から足す）
    ///
    /// **上流は Keycloak**（`container/E2E` の `keycloak`）。**テストごとに、管理の API で Keycloak の利用者と、同じメアドの使い捨ての利用者（下流）を作って消す**
    /// （上流の MPAS の利用者は 1 人で、そのメアドの下流の利用者は、ほかのテストが使う）。
    /// **外部ログイン（Google など）は E2E で回せない**ので、同じ直しをコードで確かめた。
    /// </remarks>
    [Collection(KeycloakIdP.RealmCollection)]
    public class IdFederationTwoFactorTests : TargetTestBase
    {
        /// <summary>理由の画面の文言（`ExternalLoginNeedsLocalSignInForTwoFactor` の一部。日本語で受ける）</summary>
        private const string NeedsLocalSignIn = "2 要素認証を使っている";

        /// <summary>メールを待つ長さ</summary>
        private static readonly TimeSpan MailTimeout = TimeSpan.FromSeconds(15);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationTwoFactorTests(ITestOutputHelper output) : base(output) { }

        /// <summary>テスト対象 × 上流との連携</summary>
        public static IEnumerable<object[]> Cases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                yield return new object[] { t[0], "oidc" };
                yield return new object[] { t[0], "saml2" };
            }
        }

        #region RT-562.1

        /// <summary>RT-562.1 2FA を有効にした利用者には、メアドで自動に結び付けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">oidc / saml2</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT562_1_2FAの利用者にはメアドで自動に結び付けない(string targetKey, string protocol)
        {
            TestReport r = this.Report("RT-562.1",
                "2FA を有効にした既存の利用者と同じ検証済みのメアドの上流の利用者で ID 連携しても、自動で結び付けず、サインインさせない（" + protocol.ToUpperInvariant() + "）",
                "**以前は、上流が検証済みとしたメアドで既存の利用者に自動で結び付け、2FA を通さずにサインインさせた**（上流のサインインだけで、2FA を有効にした利用者に入れた）。"
                + "**2FA を有効にした利用者には結び付けず、理由の画面を出す**（人の判断。2FA を通る前に、上流の利用者の行を残さない）。",
                "OWASP ASVS 5.0.0 6.3.4 / #562");

            await this.WithUpstreamAsync(r, targetKey, protocol, async (fed) =>
            {
                r.Step("(1) 下流の利用者で 2FA を有効にする（メアドは、上流の利用者と同じ）");

                await fed.EnableTwoFactorAsync();

                r.Step("(2) 新しいブラウザで、上流の利用者で ID 連携する");

                using (IdPClient client = fed.Local.Client())
                {
                    KeycloakIdP.Federation res = await fed.FederateAsync(client);

                    bool signedIn = await IdFederation.IsSignedInAsync(client);

                    r.Verify("下流にサインインしない", !signedIn,
                        "サインインしない", signedIn ? "**サインインした**（" + IdFederationTwoFactorTests.Describe(res) + "）" : "サインインしない");

                    bool reason = res.CallbackBody.Contains(IdFederationTwoFactorTests.NeedsLocalSignIn);

                    r.Verify("結び付けなかった理由（2FA を使っている）を画面に出す", reason,
                        "理由の画面", reason ? "理由の画面" : "**出ない**（" + IdFederationTwoFactorTests.Describe(res) + "）");
                }

                r.Step("(3) 新しいブラウザで、もう一度 ID 連携する（結び付きが残っていれば、結び付いた利用者として扱われる）");

                using (IdPClient again = fed.Local.Client())
                {
                    KeycloakIdP.Federation res = await fed.FederateAsync(again);

                    bool reason = res.CallbackBody.Contains(IdFederationTwoFactorTests.NeedsLocalSignIn);
                    bool signedIn = await IdFederation.IsSignedInAsync(again);

                    r.Verify("上流の利用者の結び付き（外部ログインの行）を残さない（2 回目も、結び付けなかった理由の画面）", reason && !signedIn,
                        "理由の画面", reason ? "理由の画面" : "**理由の画面でない**（" + IdFederationTwoFactorTests.Describe(res) + "）");
                }
            });

            r.Done();
        }

        #endregion

        #region RT-562.2

        /// <summary>RT-562.2 結び付いた利用者が 2FA を有効にしたら、ID 連携でも 2FA を通る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">oidc / saml2</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT562_2_結び付いた利用者はID連携でも2FAを通る(string targetKey, string protocol)
        {
            TestReport r = this.Report("RT-562.2",
                "上流と結び付いた利用者が 2FA を有効にしたら、ID 連携のサインインでも、MPAS の 2FA の画面へ送り、コードを入れるまでサインインさせない（" + protocol.ToUpperInvariant() + "）",
                "**以前は、結び付いた後の ID 連携のサインインで 2FA を通さなかった**（net10.0 は `bypassTwoFactor: true`。net48 は 2FA を求められるとエラーの画面で終わった）。"
                + "**上流のサインインだけでは入れず、MPAS の 2FA を通る**（人の判断。上流の `amr`・`acr` では省かない）。",
                "OWASP ASVS 5.0.0 6.3.4 / #562");

            await this.WithUpstreamAsync(r, targetKey, protocol, async (fed) =>
            {
                using (IdPClient probe = fed.Local.Client())
                {
                    MailOutbox.SkipIfUnavailable(probe.Target);
                }

                r.Step("(1) 2FA を有効にする前に、ID 連携で結び付ける（前提）");

                using (IdPClient first = fed.Local.Client())
                {
                    await fed.FederateAsync(first);

                    Assert.True(await IdFederation.IsSignedInAsync(first), "前提: 2FA を有効にする前は、ID 連携で結び付いてサインインできること");
                }

                r.Step("(2) 下流の利用者で 2FA を有効にする");

                await fed.EnableTwoFactorAsync();

                r.Step("(3) 新しいブラウザで、もう一度 ID 連携する");

                using (IdPClient client = fed.Local.Client())
                {
                    KeycloakIdP.Federation res = await fed.FederateAsync(client);

                    string location = (res.Callback == null || res.Callback.Headers.Location == null) ? null : res.Callback.Headers.Location.ToString();
                    bool toTwoFactor = location != null && location.Contains("/Account/SendCode");

                    r.Verify("2FA の手段の選択（/Account/SendCode）へ送る", toTwoFactor,
                        "/Account/SendCode", location ?? IdFederationTwoFactorTests.Describe(res));

                    bool signedIn = await IdFederation.IsSignedInAsync(client);

                    r.Verify("2FA を通るまで、サインインしない", !signedIn,
                        "サインインしない", signedIn ? "**サインインした**" : "サインインしない");

                    Assert.True(toTwoFactor, "前提: 2FA の画面へ送られること");

                    r.Step("(4) 手段に Email を選び、メールのコードを入れる");

                    HttpResponseMessage send = await client.GetAsync(AccountFlowTests.Resolve(client, res.Callback.Headers.Location));
                    string sendBody = await send.Content.ReadAsStringAsync();

                    string provider = AccountFlowTests.ProviderOptions(sendBody)
                        .FirstOrDefault(v => v.Contains("Email") || v.Contains("電子メール"));

                    Assert.True(provider != null, "前提: 2FA の手段に Email が出ること");

                    Dictionary<string, string> form = Html.HiddenInputs(sendBody);
                    form["SelectedProvider"] = provider;

                    HttpResponseMessage sent = await client.PostFormAsync(AccountFlowTests.ActionOf(client, sendBody, "/Account/SendCode"), form);

                    Assert.True(sent.Headers.Location != null && sent.Headers.Location.ToString().Contains("/Account/VerifyCode"),
                        "前提: コードの入力画面へ送られること");

                    MailOutbox.Message mail = await MailOutbox.WaitForAsync(client.Target, fed.Local.Email, null, MailTimeout);
                    string code = (mail == null) ? null : MailOutbox.FindCode(mail);

                    Assert.False(string.IsNullOrEmpty(code), "前提: コードのメールを読めること");

                    HttpResponseMessage verify = await client.GetAsync(AccountFlowTests.Resolve(client, sent.Headers.Location));
                    string verifyBody = await verify.Content.ReadAsStringAsync();

                    Dictionary<string, string> codeForm = Html.HiddenInputs(verifyBody);
                    codeForm["Code"] = code;

                    await client.PostFormAsync(AccountFlowTests.ActionOf(client, verifyBody, "/Account/VerifyCode"), codeForm);

                    bool after = await IdFederation.IsSignedInAsync(client);

                    r.Verify("コードを入れると、サインインする", after,
                        "サインインする", after ? "サインインした" : "**サインインしない**");
                }
            });

            r.Done();
        }

        #endregion

        #region RT-562.3

        /// <summary>RT-562.3 ID 連携のサインインは、2FA の印（ブラウザ記憶）を残さない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">oidc / saml2</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT562_3_ID連携のサインインは2FAの印を残さない(string targetKey, string protocol)
        {
            TestReport r = this.Report("RT-562.3",
                "ID 連携でサインインしたブラウザで、後に 2FA を有効にしてパスワードでサインインすると、2FA を求める（" + protocol.ToUpperInvariant() + "）",
                "**net48 版は、ID 連携の結び付け・作成のサインインで、2FA の印（ブラウザ記憶。`rememberBrowser: true`）を出していた**ので、"
                + "**そのブラウザでは、2FA を通っていないのに、後のパスワードのサインインで 2FA を求めなかった。**",
                "OWASP ASVS 5.0.0 6.3.4 / #562");

            await this.WithUpstreamAsync(r, targetKey, protocol, async (fed) =>
            {
                using (IdPClient client = fed.Local.Client())
                {
                    r.Step("(1) 2FA を有効にする前に、ID 連携で結び付けてサインインする");

                    await fed.FederateAsync(client);

                    Assert.True(await IdFederation.IsSignedInAsync(client), "前提: ID 連携で結び付いてサインインできること");

                    r.Step("(2) 同じブラウザで 2FA を有効にし、サインアウトする");

                    await AccountFlowTests.EnableTwoFactorAsync(client);
                    await client.SignOutAsync();

                    r.Step("(3) 同じブラウザで、パスワードでサインインする");

                    HttpResponseMessage login = await AccountFlowTests.PostLoginAsync(
                        client, fed.Local.UserName, client.Config.Get("TestUserPWD"));

                    string location = (login.Headers.Location == null) ? null : login.Headers.Location.ToString();
                    bool toTwoFactor = location != null && location.Contains("/Account/SendCode");

                    r.Verify("2FA の手段の選択（/Account/SendCode）へ送る（2FA の印が無い）", toTwoFactor,
                        "/Account/SendCode", location ?? ("HTTP " + (int)login.StatusCode));
                }
            });

            r.Done();
        }

        #endregion

        #region 部品

        /// <summary>上流（Keycloak）の利用者と、同じメアドの下流の使い捨ての利用者</summary>
        private sealed class FederatedUser
        {
            /// <summary>下流の使い捨ての利用者</summary>
            public ThrowawayUser Local;

            /// <summary>上流の鍵（下流の管理画面の行）</summary>
            public string UpstreamKey;

            /// <summary>oidc / saml2</summary>
            public string Protocol;

            /// <summary>Keycloak の利用者名</summary>
            public string KeycloakUserName;

            /// <summary>Keycloak のパスワード</summary>
            public string KeycloakPassword;

            /// <summary>上流の利用者で ID 連携する</summary>
            public Task<KeycloakIdP.Federation> FederateAsync(IdPClient client)
            {
                return KeycloakIdP.FederateAsync(client, this.UpstreamKey, this.Protocol, this.KeycloakUserName, this.KeycloakPassword);
            }

            /// <summary>下流の利用者で、パスワードでサインインして 2FA を有効にする</summary>
            public async Task EnableTwoFactorAsync()
            {
                using (IdPClient user = this.Local.Client())
                {
                    Assert.True(await user.TrySignInAsync(this.Local.UserName, user.Config.Get("TestUserPWD")),
                        "前提: 下流の利用者でパスワードでサインインできること");

                    await AccountFlowTests.EnableTwoFactorAsync(user);
                }
            }
        }

        /// <summary>上流に Keycloak を足し、Keycloak と下流に同じメアドの利用者を作って、測る（終わったら消す）</summary>
        private async Task WithUpstreamAsync(TestReport r, string targetKey, string protocol, Func<FederatedUser, Task> measure)
        {
            string kc = await KeycloakIdP.SkipIfDownAsync();
            string upstreamKey = protocol == "oidc" ? "kc562oidc" : "kc562saml";

            await using (ThrowawayUser local = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt562_"))
            using (HttpClient http = KeycloakIdP.NewHttp())
            using (IdPClient admin = this.ClientFor(targetKey))
            {
                r.Target(admin.Target.DisplayName + " ← 上流 Keycloak（" + protocol + "）。上流と下流に、同じメアドの使い捨ての利用者を作る");

                FederatedUser fed = new FederatedUser()
                {
                    Local = local,
                    UpstreamKey = upstreamKey,
                    Protocol = protocol,
                    KeycloakUserName = local.UserName,
                    KeycloakPassword = "E2e!" + Guid.NewGuid().ToString("N")
                };

                string token = await KeycloakIdP.AdminTokenAsync(http);
                string kcUserId = await KeycloakIdP.CreateUserAsync(http, token, fed.KeycloakUserName, local.Email, fed.KeycloakPassword);

                try
                {
                    await KeycloakIdP.RegisterAsUpstreamAsync(admin, upstreamKey, protocol);

                    try
                    {
                        await measure(fed);
                    }
                    finally
                    {
                        await IdFederationAdmin.DeleteAsync(admin, upstreamKey);
                    }
                }
                finally
                {
                    //  **管理のトークンを取り直す**（Keycloak の既定の寿命は 60 秒）。
                    await KeycloakIdP.DeleteUserAsync(http, await KeycloakIdP.AdminTokenAsync(http), kcUserId);
                }
            }
        }

        /// <summary>ID 連携の結果を 1 行で表す</summary>
        private static string Describe(KeycloakIdP.Federation res)
        {
            if (res.Callback == null)
            {
                return "下流へ戻らない（着いた先 " + res.LandedOn + "）";
            }

            return "HTTP " + (int)res.Callback.StatusCode
                + ((res.Callback.Headers.Location == null) ? "" : " → " + res.Callback.Headers.Location);
        }

        #endregion
    }
}
