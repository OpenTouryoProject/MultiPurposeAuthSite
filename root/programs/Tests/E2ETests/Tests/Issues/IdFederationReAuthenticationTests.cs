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
//* クラス名        ：IdFederationReAuthenticationTests
//* クラス日本語名  ：RT-563 ID 連携で、再認証の要求を上流へ伝え、上流の認証時刻を auth_time にする
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#563）
//*  2026/12/18  玄人 幸道         /Account/Logout は POST だけでサインアウトするので、SignOutAsync で POST する（#568）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-563 ID 連携（OIDC・SAML2）で、RP が求めた再認証を上流へ伝え、上流の認証時刻を `auth_time` にする。
    /// </summary>
    /// <remarks>
    /// **以前は、RP が `prompt=login`・`max_age` で再認証を求めても、ID 連携を選ぶと上流へ伝えず**（OIDC の `prompt`・SAML2 の `ForceAuthn`）、
    /// **上流のセッションのまま入れた。** **`auth_time` は、上流から戻った時刻だった**ので、上流で前に認証した利用者でも、RP には「今認証した」と伝わった
    /// （#563。OIDC Core 1.0 §2・OWASP ASVS 5.0.0 6.8.4）。
    ///
    /// 決めたこと（人の判断）：**`auth_time` は上流の認証時刻**（OIDC の `auth_time`・SAML2 の `AuthnInstant`）。
    /// **上流が時刻を返さず、再認証を求めていれば断る。**
    ///
    /// **上流は Keycloak**（`container/E2E` の `keycloak`）。**Keycloak のセッションの Cookie を、同じ IdPClient に持つ**ので、
    /// **下流でサインアウトしても、上流のセッションは残る**（上流で認証し直したかを、Keycloak のサインインの画面が出たかで見る）。
    /// </remarks>
    [Collection(KeycloakIdP.RealmCollection)]
    public class IdFederationReAuthenticationTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationReAuthenticationTests(ITestOutputHelper output) : base(output) { }

        /// <summary>テスト対象 × 上流との連携</summary>
        public static IEnumerable<object[]> Cases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                yield return new object[] { t[0], "oidc" };
                yield return new object[] { t[0], "saml2" };
            }
        }

        /// <summary>テスト対象 × OIDC の上流だけ</summary>
        /// <remarks>
        /// **上流の認証時刻を使うことは、OIDC の上流でだけ測る。**
        /// **Keycloak の SAML2 の応答の `AuthnInstant` は、認証した時刻ではなく応答を作った時刻**なので（OPERATION のログで確かめた。2026/12/15）、
        /// **上流のセッションが古くても、MPAS には「今認証した」と伝わる**（MPAS はそれを使う。正しく返す上流なら OIDC と同じに効く）。
        /// **`AuthnInstant` の読み方は、単体テスト `IdFederationAuthTimeTests` で測る。** SAML2 の再認証（`ForceAuthn`）は `RT-563.1` で測る。
        /// </remarks>
        public static IEnumerable<object[]> OidcCases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                yield return new object[] { t[0], "oidc" };
            }
        }

        #region RT-563.1

        /// <summary>RT-563.1 prompt=login の再認証を、上流へ伝える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">oidc / saml2</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT563_1_promptのloginの再認証を上流へ伝える(string targetKey, string protocol)
        {
            TestReport r = this.Report("RT-563.1",
                "ID 連携でサインインした利用者に RP が prompt=login を求め、利用者が ID 連携を選ぶと、上流にも再認証を求める（" + protocol.ToUpperInvariant() + "）",
                "**以前は、上流へ再認証を伝えず**（OIDC の `prompt=login`・SAML2 の `ForceAuthn`）、**上流のセッションのまま入れ、今の時刻を `auth_time` にした。**"
                + "**上流のサインインの画面が出て、`auth_time` は再認証を求めた後の時刻になる。**",
                "OIDC Core 1.0 §3.1.2.1 / SAML Core 3.4.1 / OWASP ASVS 5.0.0 6.8.4 / #563");

            await this.WithUpstreamAsync(r, targetKey, protocol, async (fed, client, reg) =>
            {
                r.Step("(1) ID 連携でサインインする（上流にもセッションができる）");

                await fed.FederateAsync(client);
                Assert.True(await IdFederation.IsSignedInAsync(client), "前提: ID 連携でサインインできること");
                await Flows.EnsureConsentAsync(client, reg);

                r.Step("(2) RP が prompt=login で認可を求める（再認証の印を残してサインアウトし、サインインの画面へ）");

                long askedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                Dictionary<string, string> q = IdFederationReAuthenticationTests.Parameters(reg, "state-rt5631", "prompt", "login");

                //  **ID トークンに auth_time を載せさせる**（`max_age` が無いと、MPAS は auth_time を載せない。クエリの `claims` は読まない）。
                //    **600 秒は、再認証には効かない長さ**（再認証は `prompt=login` で求める）。
                q["max_age"] = "600";
                string returnUrl = await IdFederationReAuthenticationTests.ToSignInAsync(client, q);

                r.Step("(3) サインインの画面で、ID 連携を選ぶ");

                KeycloakIdP.Federation again = await fed.FederateAsync(client, returnUrl);

                r.Verify("**上流でも認証し直す**（上流のサインインの画面が出る）", again.AtKeycloak,
                    "上流のサインインの画面", again.AtKeycloak ? "出た" : "**出ない**（" + IdFederationReAuthenticationTests.Describe(again) + "）");

                r.Step("(4) 認可コードを受け、ID トークンの auth_time を見る");

                List<string> why = new List<string>();
                long? authTime = await IdFederationReAuthenticationTests.AuthTimeAsync(client, reg, q, why);

                r.Verify("auth_time は、再認証を求めた後の時刻", authTime.HasValue && askedAt - 1 <= authTime.Value,
                    "求めた時刻（" + askedAt + "）以後", authTime.HasValue ? authTime.Value.ToString() : "**" + string.Join("。", why) + "**");
            });

            r.Done();
        }

        #endregion

        #region RT-563.2

        /// <summary>RT-563.2 auth_time は、上流の認証時刻</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">oidc（SAML2 は `OidcCases` の remarks）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(OidcCases))]
        public async Task RT563_2_auth_timeは上流の認証時刻(string targetKey, string protocol)
        {
            TestReport r = this.Report("RT-563.2",
                "上流のセッションが残ったまま ID 連携でサインインし直すと、auth_time は上流で認証した時刻になる（" + protocol.ToUpperInvariant() + "）",
                "**以前は、上流から戻った時刻を `auth_time` にしていた**ので、**上流で前に認証した利用者でも、RP には「今認証した」と伝わった。**"
                + "**上流の認証時刻（OIDC の `auth_time`・SAML2 の `AuthnInstant`）にする**（人の判断）。",
                "OIDC Core 1.0 §2 / SAML Core 2.7.2 / OWASP ASVS 5.0.0 6.8.4 / #563");

            await this.WithUpstreamAsync(r, targetKey, protocol, async (fed, client, reg) =>
            {
                r.Step("(1) ID 連携でサインインする（上流で認証する）");

                KeycloakIdP.Federation first = await fed.FederateAsync(client);
                Assert.True(first.AtKeycloak && await IdFederation.IsSignedInAsync(client), "前提: 上流で認証して ID 連携でサインインできること");
                long firstEnd = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                await Flows.EnsureConsentAsync(client, reg);

                r.Step("(2) 少し待ち、下流だけサインアウトして、もう一度 ID 連携する（上流のセッションのまま）");

                await Task.Delay(TimeSpan.FromSeconds(4));
                await client.SignOutAsync();

                long secondStart = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                KeycloakIdP.Federation second = await fed.FederateAsync(client);
                Assert.True(!second.AtKeycloak && await IdFederation.IsSignedInAsync(client), "前提: 上流のセッションのまま、ID 連携でサインインできること");

                r.Step("(3) max_age を付けて認可コードを受け、ID トークンの auth_time を見る");

                long? authTime = await IdFederationReAuthenticationTests.AuthTimeAsync(client, reg,
                    IdFederationReAuthenticationTests.Parameters(reg, "state-rt5632", "max_age", "600"));

                r.Verify("auth_time は、上流で認証した時刻（2 回目の ID 連携より前）",
                    authTime.HasValue && authTime.Value <= firstEnd && authTime.Value < secondStart,
                    "1 回目の ID 連携の時刻（" + firstEnd + "）以前", authTime.HasValue
                        ? authTime.Value + (secondStart <= authTime.Value ? "（**2 回目の ID 連携の時刻**）" : "")
                        : "**ID トークンが返らない**");
            });

            r.Done();
        }

        #endregion

        #region RT-563.3

        /// <summary>RT-563.3 上流の認証が max_age より古ければ、上流でも認証し直させる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">oidc（SAML2 は `OidcCases` の remarks）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(OidcCases))]
        public async Task RT563_3_上流の認証がmax_ageより古ければ上流で認証し直させる(string targetKey, string protocol)
        {
            TestReport r = this.Report("RT-563.3",
                "上流のセッションが max_age より古いとき、ID 連携でサインインすると、上流でも認証し直させてから認可コードを出す（" + protocol.ToUpperInvariant() + "）",
                "**以前は、ID 連携でサインインした時刻を `auth_time` にしていたので、上流のセッションが古くても `max_age` を満たし、上流で認証し直さずに認可コードを出した。**"
                + "**上流の認証時刻で `max_age` を判定し、超えていれば再認証の印を残してサインインし直させ、上流にも再認証を求める。**",
                "OIDC Core 1.0 §3.1.2.1 / OWASP ASVS 5.0.0 6.8.4 / #563");

            await this.WithUpstreamAsync(r, targetKey, protocol, async (fed, client, reg) =>
            {
                r.Step("(1) ID 連携でサインインして同意を記録し、下流だけサインアウトする");

                await fed.FederateAsync(client);
                Assert.True(await IdFederation.IsSignedInAsync(client), "前提: ID 連携でサインインできること");
                await Flows.EnsureConsentAsync(client, reg);
                await client.SignOutAsync();

                r.Step("(2) 少し待ち、RP が max_age=2 で認可を求める（サインインしていないので、サインインの画面へ）");

                await Task.Delay(TimeSpan.FromSeconds(4));

                Dictionary<string, string> q = IdFederationReAuthenticationTests.Parameters(reg, "state-rt5633", "max_age", "2");
                string returnUrl = await IdFederationReAuthenticationTests.ToSignInAsync(client, q);

                r.Step("(3) ID 連携を選ぶ（上流のセッションのまま戻る）");

                KeycloakIdP.Federation second = await fed.FederateAsync(client, returnUrl);
                Assert.False(second.AtKeycloak, "前提: 上流のセッションのまま戻ること");

                r.Step("(4) 戻り先の認可要求を送る");

                long askedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                AuthZResponse authz = await client.AuthorizeAsync(q);

                r.Verify("**上流の認証が max_age より古いので、認可コードを出さずに再認証へ送る**", string.IsNullOrEmpty(authz.Code),
                    "code なし", string.IsNullOrEmpty(authz.Code) ? "なし" : "**発行された**（上流のセッションの古さを見ていない）");


                r.Step("(5) 再認証の画面で ID 連携を選ぶと、上流でも認証し直す");

                string again = await IdFederationReAuthenticationTests.ToSignInAsync(client, q, authz);
                KeycloakIdP.Federation third = await fed.FederateAsync(client, again);

                r.Verify("**上流でも認証し直す**（上流のサインインの画面が出る）", third.AtKeycloak,
                    "上流のサインインの画面", third.AtKeycloak ? "出た" : "**出ない**（" + IdFederationReAuthenticationTests.Describe(third) + "）");

                long? authTime = await IdFederationReAuthenticationTests.AuthTimeAsync(client, reg, q);

                r.Verify("認可コードが出て、auth_time は再認証を求めた後の時刻",
                    authTime.HasValue && askedAt - 1 <= authTime.Value,
                    "求めた時刻（" + askedAt + "）以後", authTime.HasValue ? authTime.Value.ToString() : "**ID トークンが返らない**");
            });

            r.Done();
        }

        #endregion

        #region 部品

        /// <summary>上流（Keycloak）の利用者と、同じメアドの下流の使い捨ての利用者</summary>
        private sealed class FederatedUser
        {
            /// <summary>上流の鍵（下流の管理画面の行）</summary>
            public string UpstreamKey;

            /// <summary>oidc / saml2</summary>
            public string Protocol;

            /// <summary>Keycloak の利用者名</summary>
            public string KeycloakUserName;

            /// <summary>Keycloak のパスワード</summary>
            public string KeycloakPassword;

            /// <summary>上流の利用者で ID 連携する</summary>
            public Task<KeycloakIdP.Federation> FederateAsync(IdPClient client, string returnUrl = null)
            {
                return KeycloakIdP.FederateAsync(client, this.UpstreamKey, this.Protocol, this.KeycloakUserName, this.KeycloakPassword, returnUrl);
            }
        }

        /// <summary>認可要求のパラメタ</summary>
        private static Dictionary<string, string> Parameters(ClientRegistration reg, string state, string name, string value)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "scope", "openid email" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "redirect_uri", reg.RedirectUri },
                { name, value }
            };
        }

        /// <summary>認可要求を送り、サインインの画面まで進めて、その ReturnUrl を返す</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="q">認可要求のパラメタ</param>
        /// <param name="first">送った後の応答（在れば、送らずにそこから進める）</param>
        private static async Task<string> ToSignInAsync(IdPClient client, Dictionary<string, string> q, AuthZResponse first = null)
        {
            AuthZResponse authz = first ?? await client.AuthorizeAsync(q);
            string location = authz.Location;

            for (int i = 0; i < 5 && !string.IsNullOrEmpty(location); i++)
            {
                Uri uri = new Uri(new Uri(client.Target.BaseUrl), location);

                if (uri.AbsolutePath.EndsWith("/Account/Login", StringComparison.OrdinalIgnoreCase))
                {
                    string ret = System.Web.HttpUtility.ParseQueryString(uri.Query)["ReturnUrl"];
                    Assert.False(string.IsNullOrEmpty(ret), "前提: サインインの画面に ReturnUrl が付くこと");
                    return ret;
                }

                HttpResponseMessage res = await client.GetAsync(uri.ToString());
                location = (res.Headers.Location == null) ? null : res.Headers.Location.ToString();
            }

            Assert.Fail("前提: サインインの画面へ送られること（" + authz + "）");
            return null;
        }

        /// <summary>認可要求を送って認可コードを受け、ID トークンの auth_time を返す</summary>
        private static async Task<long?> AuthTimeAsync(IdPClient client, ClientRegistration reg, Dictionary<string, string> q, List<string> why = null)
        {
            AuthZResponse authz = await client.AuthorizeAsync(q);

            if (string.IsNullOrEmpty(authz.Code))
            {
                why?.Add("認可コードが返らない（" + authz + "）");
                return null;
            }

            JsonResponse token = await Flows.ExchangeCodeAsync(client, reg, authz.Code, reg.RedirectUri);

            if (string.IsNullOrEmpty(token.IdToken))
            {
                why?.Add("ID トークンが返らない");
                return null;
            }

            JsonElement payload = Jwt.Payload(token.IdToken);

            return payload.TryGetProperty("auth_time", out JsonElement t) && t.ValueKind == JsonValueKind.Number
                ? t.GetInt64() : (long?)null;
        }

        /// <summary>ID 連携の結果を 1 行で表す（着いた先と、下流の戻り口の応答）</summary>
        private static string Describe(KeycloakIdP.Federation res)
        {
            if (res.Callback == null)
            {
                return "下流へ戻らない（着いた先 " + res.LandedOn + "）";
            }

            return "上流のセッションのまま戻った。HTTP " + (int)res.Callback.StatusCode
                + ((res.Callback.Headers.Location == null) ? "" : " → " + res.Callback.Headers.Location);
        }

        /// <summary>上流に Keycloak を足し、Keycloak と下流に同じメアドの利用者を作って、測る（終わったら消す）</summary>
        private async Task WithUpstreamAsync(TestReport r, string targetKey, string protocol,
            Func<FederatedUser, IdPClient, ClientRegistration, Task> measure)
        {
            await KeycloakIdP.SkipIfDownAsync();
            string upstreamKey = protocol == "oidc" ? "kc563oidc" : "kc563saml";

            await using (ThrowawayUser local = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt563_"))
            using (HttpClient http = KeycloakIdP.NewHttp())
            using (IdPClient admin = this.ClientFor(targetKey))
            {
                r.Target(admin.Target.DisplayName + " ← 上流 Keycloak（" + protocol + "）。上流と下流に、同じメアドの使い捨ての利用者を作る / client_name=" + KnownClients.TestClient);

                FederatedUser fed = new FederatedUser()
                {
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
                        using (IdPClient client = local.Client())
                        {
                            await measure(fed, client, Flows.Registration(client, KnownClients.TestClient));
                        }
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

        #endregion
    }
}
