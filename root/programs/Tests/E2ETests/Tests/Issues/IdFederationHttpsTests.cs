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
//* クラス名        ：IdFederationHttpsTests
//* クラス日本語名  ：RT-577.1 ID 連携の上流の Token の口が https でなければ、500 にせず断る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規（#577）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-577. **ID 連携の上流の Token の口が https（かループバックの http）でなければ、Open棟梁 の部品が送らずに断る。下流は 500 にせず、エラーの画面を出す**。
    /// </summary>
    /// <remarks>
    /// **Open棟梁 の部品（OpenTouryo#806）は、資格情報・トークンを載せる要求を、https でない口へ送らず、`ArgumentException` で断る。**
    /// **以前（#577 の前）は、下流がその例外を受けず、ID 連携の戻り（`/Account/IDFederationRedirectEndPoint`）が 500 になった**（net48 は例外の画面への 302）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-577.1`** | **管理画面で、Token の口だけをループバックでない http にした OIDC の上流の行を足し、その上流で ID 連携すると、上流は認可コードを返すが、下流の戻りはエラーの画面（HTTP 200）で、サインインしない** |
    ///
    /// - **Token の口のホストは名前を引けない（`.invalid`）**：部品は送る前に断るので、名前を引くところまで行かない（直す前の部品なら、名前を引けずに失敗する）
    /// - **手元のサイトの設定に `OAuth2AndOidcRequireHttps` は無い（既定の true）。** `container/E2E` の下流は、コンテナの中の上流へ http で送るので false にしてある（#577）
    /// - **行には、上流の Discovery の `issuer` を入れる**（無いと、Token の要求より前の、認可応答の `iss` の照合（#549）で断られ、この分岐に届かない。はじめの版はそうなっており、直す前の版でも通った）
    /// - 上流のクライアントは、`RT-358.1` と同じく既定の上流のもの（`test.ps1` が `E2E_IdFederationClientId_*` で渡す）
    /// </remarks>
    public class IdFederationHttpsTests : TargetTestBase
    {
        /// <summary>足す上流の行の鍵</summary>
        private const string TestKey = "e2e_rt577_http_token";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationHttpsTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-577.1

        /// <summary>RT-577.1 上流の Token の口が https でなければ、下流は 500 にせず、エラーの画面を出してサインインさせない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT57701_上流のTokenの口がhttpsでなければ500にせず断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            using (IdPClient client = this.Client(targetKey))
            {
                await admin.SignInAsAdministratorAsync();

                string index = await IdFederationAdmin.SkipIfLockedDownAsync(admin);
                string upstream = await IdFederation.SkipIfUpstreamIsDownAsync(client);

                TestReport r = this.Report("RT-577.1",
                    "**上流の Token の口がループバックでない http の OIDC の上流で ID 連携すると、上流が認可コードを返しても、下流の戻りはエラーの画面（HTTP 200）で、サインインしない**",
                    "**資格情報（client_secret・認可コード）を、暗号化しない接続で送らない**（Open棟梁 の部品が送らずに断る。OpenTouryo#806）。"
                    + "**断られたことは上流の設定の誤りなので、500 にせず、理由を残してエラーの画面にする。**"
                    + "**以前は、部品の例外を受けず、戻りが 500 になった**（net48 は例外の画面への 302）。",
                    "RFC 6749 §3.2・§10.9 / #577");

                string clientId = Environment.GetEnvironmentVariable("E2E_IdFederationClientId_" + targetKey);
                string clientSecret = Environment.GetEnvironmentVariable("E2E_IdFederationClientSecret_" + targetKey);

                Skip.If(string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(clientSecret),
                    "上流のクライアントが分かりません（test.ps1 が E2E_IdFederationClientId_" + targetKey + " を渡す）。");

                r.Target(client.Target.DisplayName + " ← 上流 " + upstream + "（user store に足した、Token の口が http の行）");

                if (IdFederationAdmin.Contains(index, IdFederationHttpsTests.TestKey))
                {
                    await IdFederationAdmin.DeleteAsync(admin, IdFederationHttpsTests.TestKey);
                }

                //  **行に上流の issuer を入れる**（無いと、Token の要求より前の `iss` の照合（#549）で断られ、測りたい分岐に届かない）。
                string issuer;

                using (JsonDocument discovery = JsonDocument.Parse(
                    await (await client.GetAsync(upstream.TrimEnd('/') + "/.well-known/openid-configuration")).Content.ReadAsStringAsync()))
                {
                    issuer = discovery.RootElement.GetProperty("issuer").GetString();
                }

                try
                {
                    r.Step("(1) 管理画面で、Token の口だけをループバックでない http（http://upstream-rt577.invalid/token）にした OIDC の上流の行を足す");

                    HttpResponseMessage create = await IdFederationAdmin.CreateAsync(
                        admin, IdFederationHttpsTests.TestKey, "oidc",
                        "E2E RT-577 Upstream (http token endpoint)", "",
                        new Dictionary<string, string>()
                        {
                            { "ClientID", clientId },
                            { "ClientSecret", clientSecret },
                            { "Issuer", issuer },
                            { "AuthorizeEndpoint", upstream.TrimEnd('/') + "/authorize" },
                            { "TokenEndpoint", "http://upstream-rt577.invalid/token" },
                            { "UserInfoEndpoint", upstream.TrimEnd('/') + "/userinfo" }
                        });

                    Assert.True(
                        create.StatusCode == HttpStatusCode.Found
                        || create.StatusCode == HttpStatusCode.Redirect
                        || create.StatusCode == HttpStatusCode.SeeOther,
                        "前提: 上流の行を足せること（HTTP " + (int)create.StatusCode + "）");

                    r.Step("(2) 上流でサインインしておき、下流でその上流を選んで ID 連携する");

                    Assert.True(await IdFederation.SignInUpstreamAsync(client, upstream), "前提: 上流にサインインできること");

                    FederationResult fed = await IdFederation.FederateAsync(
                        client, TestEnv.TestUserName(targetKey), IdFederationHttpsTests.TestKey);

                    r.Verify("上流は認可コードを返す（上流の行の認可の口とクライアントは正しい）", fed.Authorized,
                        "code あり", fed.Authorized ? "あり（値は伏せる）" : "**無し**");

                    Assert.True(fed.Authorized, "前提: 上流が認可コードを返すこと");

                    r.Step("(3) 下流の戻りは、Token の口へ送らずに、エラーの画面を出す");

                    int status = fed.Callback == null ? 0 : (int)fed.Callback.StatusCode;
                    string location = fed.Callback?.Headers.Location?.ToString() ?? "";

                    r.VerifyEqual("下流の戻りの状態コード（エラーの画面。以前は 500、net48 は例外の画面への 302）", "200",
                        status + (location == "" ? "" : "（Location: " + location + "）"));

                    bool signedIn = await IdFederation.IsSignedInAsync(client);

                    r.Verify("下流にサインインしていない", !signedIn,
                        "サインインしない", signedIn ? "**サインインした**" : "サインインしていない");
                }
                finally
                {
                    await IdFederationAdmin.DeleteAsync(admin, IdFederationHttpsTests.TestKey);
                }

                r.Done();
            }
        }

        #endregion
    }
}
