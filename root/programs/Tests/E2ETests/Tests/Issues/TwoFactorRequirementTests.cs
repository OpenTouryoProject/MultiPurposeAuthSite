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
//* クラス名        ：TwoFactorRequirementTests
//* クラス日本語名  ：RT-569.3・.4 2FA を求める利用者（RequireTwoFactorFor）と、ROPC の 2FA
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#569）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-569.3・.4 **2FA を求める利用者（`RequireTwoFactorFor`）を、2FA を有効にするまで先へ進ませない。ROPC は 2FA の利用者を断る**（#569）。
    /// </summary>
    /// <remarks>
    /// **RT-569.3 は通しで回す**（雛形の既定 `none` で測れる）。
    /// **RT-569.4 は `RequireTwoFactorFor=all` で単独で回す**（通しでは Skip。管理者も求められるので、ほかのテストが回らない）：
    ///
    ///     $env:RequireTwoFactorFor = 'all'
    ///     .\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~TwoFactorRequirementTests"
    ///
    /// **RT-569.4 は種データのテスト利用者を使う**（使い捨ての利用者は管理者が作るが、管理者も 2FA の設定へ送られる）。
    /// **2FA を有効にして測り、終わったら無効に戻す。**
    /// </remarks>
    public class TwoFactorRequirementTests : TargetTestBase
    {
        /// <summary>2FA の設定へ送った印（`/Manage/Index?message=TwoFactorRequired`）</summary>
        private const string RequiredMarker = "TwoFactorRequired";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public TwoFactorRequirementTests(ITestOutputHelper output) : base(output) { }

        #region RT-569.3

        /// <summary>RT-569.3 ROPC は、2FA を有効にした利用者を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT56903_ROPCは2FAの利用者を断る(string targetKey)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                Skip.IfNot(TwoFactorRequirementTests.ScopeOf(probe) == "none",
                    "RequireTwoFactorFor が none でありません（この確かめは、求めない配備で、利用者が自分で 2FA を有効にした場合を測る）。");

                //  **ROPC は雛形の既定で無効**（#220）。有効な環境でだけ測る。
                await Flows.SkipIfGrantTypeNotSupportedAsync(probe, "password");
            }

            TestReport r = this.Report("RT-569.3",
                "ROPC（grant_type=password）は、2FA を有効にした利用者を、正しいパスワードでも invalid_grant で断る",
                "**ROPC は 2FA を行えない**ので、**以前は、2FA を有効にした利用者にも、パスワードだけでトークンを出していた**（2FA を越える経路）。"
                + "**応答は誤パスワードと同じ `invalid_grant`**（#443）。",
                "OWASP ASVS 5.0.0 6.3.3 / RFC 6749 §5.2（invalid_grant）/ #569");

            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt5693_"))
            using (IdPClient client = user.Client())
            {
                string password = client.Config.Get("TestUserPWD");
                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("POST /token（grant_type=password。利用者 = 使い捨て）");

                r.Step("(1) 2FA を有効にする前は、正しいパスワードで access_token が出る（断る前の確認）");

                JsonResponse before = await TwoFactorRequirementTests.PasswordGrantAsync(client, reg, user.UserName, password);

                r.Verify("access_token が出る", !string.IsNullOrEmpty(before.AccessToken),
                    "出る", string.IsNullOrEmpty(before.AccessToken) ? "**出ない（error=" + (before.Error ?? "なし") + "）**" : "出た");

                r.Step("(2) 管理画面で 2FA を有効にする");

                await client.SignInAsync(user.UserName);
                await TwoFactorRequirementTests.EnableTwoFactorAsync(client, password);

                r.Step("(3) 2FA を有効にした後は、正しいパスワードでも invalid_grant で断られる");

                JsonResponse after = await TwoFactorRequirementTests.PasswordGrantAsync(client, reg, user.UserName, password);

                r.Verify("access_token が出ない", string.IsNullOrEmpty(after.AccessToken),
                    "出ない", string.IsNullOrEmpty(after.AccessToken) ? "出ない" : "**出た**");

                r.VerifyEqual("error", "invalid_grant", after.Error);

                r.Done();
            }
        }

        #endregion

        #region RT-569.4

        /// <summary>RT-569.4 2FA を求める利用者は、2FA を有効にするまで先へ進めない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT56904_2FAを求める利用者は2FAを有効にするまで先へ進めない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                Skip.IfNot(TwoFactorRequirementTests.ScopeOf(client) == "all",
                    "RequireTwoFactorFor が all でありません（通しは none で回す。$env:RequireTwoFactorFor = 'all' で単独で回して測る）。");

                TestReport r = this.Report("RT-569.4",
                    "2FA を求める利用者（RequireTwoFactorFor=all）は、パスワードでサインインしても、2FA を有効にするまで、"
                    + "管理画面の 2FA の設定のほか（認可エンドポイントを含む）へ進めず、ROPC も断られる",
                    "**以前は、2FA を求める設定が無く、管理者も含めて、パスワードだけで管理画面と RP への認可を使えた。**"
                    + "**2FA を有効にした後は、先へ進める。**",
                    "OWASP ASVS 5.0.0 6.3.3 / #569");

                string password = client.Config.Get("TestUserPWD");
                string userName = TestEnv.TestUserName(targetKey);

                r.Target("GET /Manage/ConsentGrants・/authorize（種データのテスト利用者。パスワードでサインイン）");

                r.Step("(1) パスワードでサインインし、2FA の設定でない画面と、認可エンドポイントを開く");

                await client.SignInAsync();

                try
                {
                    using (HttpResponseMessage res = await client.GetAsync("/Manage/ConsentGrants"))
                    {
                        string location = TwoFactorRequirementTests.LocationOf(res);

                        r.Verify("管理画面の 2FA の設定でない画面は、2FA の設定へ送られる",
                            TwoFactorRequirementTests.IsSentToSettings(res),
                            "/Manage/Index?message=TwoFactorRequired へ 302", (int)res.StatusCode + " " + location);
                    }

                    using (HttpResponseMessage res = await client.GetAsync("/authorize?response_type=code&client_id=e2e_rt5694"))
                    {
                        string location = TwoFactorRequirementTests.LocationOf(res);

                        r.Verify("認可エンドポイントも、2FA の設定へ送られる（RP へ認可を出さない）",
                            TwoFactorRequirementTests.IsSentToSettings(res),
                            "/Manage/Index?message=TwoFactorRequired へ 302", (int)res.StatusCode + " " + location);
                    }

                    using (HttpResponseMessage res = await client.GetAsync("/Manage/Index?message=TwoFactorRequired"))
                    {
                        r.Verify("2FA の設定の画面（/Manage/Index）は開ける", res.StatusCode == HttpStatusCode.OK,
                            "200", ((int)res.StatusCode).ToString());
                    }

                    r.Step("(2) API の口（Discovery）は、Cookie 付きでも 2FA の設定へ送らない。ROPC は、2FA を有効にしていない、求められた利用者を断る（ROPC が有効な配備だけ）");

                    using (HttpResponseMessage res = await client.GetAsync("/.well-known/openid-configuration"))
                    {
                        r.Verify("Discovery は、Cookie 付きでも 200（API の口は止めない）", res.StatusCode == HttpStatusCode.OK,
                            "200", (int)res.StatusCode + " " + TwoFactorRequirementTests.LocationOf(res));
                    }

                    JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");

                    if (discovery.ArrayContains("grant_types_supported", "password"))
                    {
                        JsonResponse ropc = await TwoFactorRequirementTests.PasswordGrantAsync(
                            client, Flows.Registration(client, KnownClients.MvcSample), userName, password);

                        r.Verify("access_token が出ない", string.IsNullOrEmpty(ropc.AccessToken),
                            "出ない", string.IsNullOrEmpty(ropc.AccessToken) ? "出ない" : "**出た**");

                        r.VerifyEqual("error", "invalid_grant", ropc.Error);
                    }
                    else
                    {
                        r.Observe("ROPC", "無効（測らなかった）");
                    }

                    r.Step("(3) 2FA を有効にすると、先へ進める");

                    await TwoFactorRequirementTests.EnableTwoFactorAsync(client, password);

                    using (HttpResponseMessage res = await client.GetAsync("/Manage/ConsentGrants"))
                    {
                        r.Verify("2FA を有効にした後は、管理画面のほかの画面を開ける", res.StatusCode == HttpStatusCode.OK,
                            "200", (int)res.StatusCode + " " + TwoFactorRequirementTests.LocationOf(res));
                    }
                }
                finally
                {
                    //  **種データの利用者なので、2FA を無効に戻す**（無効のままなら何もしない）。
                    await TwoFactorRequirementTests.DisableTwoFactorAsync(client, password);
                }

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>この配備の RequireTwoFactorFor（環境変数が構成ファイルより強い。小文字。未設定は none）</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>値</returns>
        internal static string ScopeOf(IdPClient client)
        {
            string value = Environment.GetEnvironmentVariable("RequireTwoFactorFor");

            if (string.IsNullOrEmpty(value))
            {
                value = client.Config.Get("RequireTwoFactorFor");
            }

            value = (value ?? "").Trim().ToLowerInvariant();

            return (value.Length == 0) ? "none" : value;
        }

        /// <summary>2FA の設定へ送られたか（`/Manage/Index?message=TwoFactorRequired` への 302）</summary>
        /// <param name="res">応答</param>
        /// <returns>送られたなら true</returns>
        internal static bool IsSentToSettings(HttpResponseMessage res)
        {
            string location = TwoFactorRequirementTests.LocationOf(res);

            return (res.StatusCode == HttpStatusCode.Found || res.StatusCode == HttpStatusCode.Redirect)
                && location.Contains("/Manage")
                && location.Contains(TwoFactorRequirementTests.RequiredMarker);
        }

        /// <summary>Location ヘッダ（無ければ空）</summary>
        /// <param name="res">応答</param>
        /// <returns>Location</returns>
        private static string LocationOf(HttpResponseMessage res)
        {
            return (res.Headers.Location == null) ? "" : res.Headers.Location.ToString();
        }

        /// <summary>管理画面から 2FA を有効にする</summary>
        /// <param name="client">サインインした IdPClient</param>
        /// <param name="password">今のパスワード（出力しないこと）</param>
        /// <returns>Task</returns>
        private static async Task EnableTwoFactorAsync(IdPClient client, string password)
        {
            string index = await client.GetStringAsync("/Manage/Index");

            using (await client.PostFormAsync("/Manage/EnableTwoFactorAuthentication", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(index) },
                { "password", password }
            })) { }
        }

        /// <summary>管理画面から 2FA を無効にする</summary>
        /// <param name="client">サインインした IdPClient</param>
        /// <param name="password">今のパスワード（出力しないこと）</param>
        /// <returns>Task</returns>
        private static async Task DisableTwoFactorAsync(IdPClient client, string password)
        {
            string index = await client.GetStringAsync("/Manage/Index");

            using (await client.PostFormAsync("/Manage/DisableTwoFactorAuthentication", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(index) },
                { "password", password }
            })) { }
        }

        /// <summary>`/token` を `grant_type=password` で叩く</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント登録</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード（出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        private static Task<JsonResponse> PasswordGrantAsync(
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
