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
//* クラス名        ：IdFederationRedirectTests
//* クラス日本語名  ：RT-653.1 ID 連携の上流の Token の口がリダイレクトしても、追わずに、500 にせず断る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/02  玄人 幸道         新規（#658）
//*  2027/01/02  玄人 幸道         RT-658.1 を RT-653.1 に置き換えた（共有の HttpClient がリダイレクトを追わなくなり、転送の先に届かないことを検証にした。#653）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-653. **ID 連携の上流の Token の口がリダイレクトしても、下流は追わずに（転送の先へ送り直さずに）、500 にせず、エラーの画面を出す。**
    /// </summary>
    /// <remarks>
    /// **共有の HttpClient（`Helper`）は、リダイレクトを追わない**（OWASP ASVS 5.0.0 15.3.2。#653）。
    /// **以前（#653 の前）は追い、307 なら要求の本文（client_secret・認可コード）ごと転送の先へ送り直した。**
    /// Open棟梁 の部品（OpenTouryo#889）は、追った後に応答を断るだけなので、送り直しは止められなかった（#658 の `RT-658.1` が、転送の先に 1 回届くことを観測した）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-653.1`** | **管理画面で、Token の口をテストの受け口（ループバックの http）にした OIDC の上流の行を足す。その口は 307 で受け口の別のパスへ送り直す。その上流で ID 連携すると、転送の先に要求が届かず、下流は 500 にせず、エラーの画面を出し、サインインさせない。断った理由が「応答を読めない」であることを、操作ログで確かめる** |
    ///
    /// - **`RT-658.1`（部品が追った応答を断ったときに 500 にしない）を置き換えた。** 共有の HttpClient が追わないので、部品が例外で断る経路は通らない（#658 の `catch` は備えとして残す）
    /// - **受け口（`LocalHttpProbe`）は、テストと同じ機械の `127.0.0.1` で受ける**。サイトも同じ機械で動く（`RT-484.8` と同じ）
    /// - **上流の行の鍵は実行ごとに変える**（操作ログの前の実行の行を拾わない）。手順の文面には入れない（`TESTCASES.md` が実行ごとに変わらない。#578）
    /// - 行には上流の Discovery の `issuer` を入れる（`RT-577.1` と同じ。無いと `iss` の照合（#549）で先に断られる）
    /// - **UserInfo の口は測らない**（署名の合う id_token を返す上流が要る）。直したのは同じ形の読み取りである
    /// </remarks>
    public class IdFederationRedirectTests : TargetTestBase
    {
        /// <summary>足す上流の行の鍵の接頭辞（実行ごとに乱数を付ける）</summary>
        private const string TestKeyPrefix = "e2e_rt653_";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationRedirectTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-653.1

        /// <summary>RT-653.1 上流の Token の口がリダイレクトしても、下流は追わずに、500 にせず、エラーの画面を出してサインインさせない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT65301_上流のTokenの口がリダイレクトしても追わずに500にせず断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            using (IdPClient client = this.Client(targetKey))
            using (LocalHttpProbe probe = new LocalHttpProbe())
            {
                await admin.SignInAsAdministratorAsync();

                string index = await IdFederationAdmin.SkipIfLockedDownAsync(admin);
                string upstream = await IdFederation.SkipIfUpstreamIsDownAsync(client);

                TestReport r = this.Report("RT-653.1",
                    "**上流の Token の口がリダイレクトする OIDC の上流で ID 連携すると、上流が認可コードを返しても、下流は転送の先へ要求を送り直さず、戻りは 500 にせず、エラーの画面を出し、サインインさせない**",
                    "**外へ出す要求は、意図しないリダイレクトを追わない**（資格情報を載せた要求を、別の相手へ送り直さない）。"
                    + "**読めない応答（3xx の本文）は、上流の設定の誤りとして、500 にせず、理由を残してエラーの画面にする。**"
                    + "**以前は追い、307 なら本文（client_secret・認可コード）ごと転送の先へ送り直した。**",
                    "OWASP ASVS 5.0.0 15.3.2 / #653");

                string clientId = Environment.GetEnvironmentVariable("E2E_IdFederationClientId_" + targetKey);
                string clientSecret = Environment.GetEnvironmentVariable("E2E_IdFederationClientSecret_" + targetKey);

                Skip.If(string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(clientSecret),
                    "上流のクライアントが分かりません（test.ps1 が E2E_IdFederationClientId_" + targetKey + " を渡す）。");

                r.Target(client.Target.DisplayName + " ← 上流 " + upstream + "（user store に足した、Token の口がリダイレクトする行）");

                string testKey = IdFederationRedirectTests.TestKeyPrefix
                    + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();

                //  **行に上流の issuer を入れる**（無いと、Token の要求より前の `iss` の照合（#549）で断られ、測りたい分岐に届かない）。
                string issuer;

                using (JsonDocument discovery = JsonDocument.Parse(
                    await (await client.GetAsync(upstream.TrimEnd('/') + "/.well-known/openid-configuration")).Content.ReadAsStringAsync()))
                {
                    issuer = discovery.RootElement.GetProperty("issuer").GetString();
                }

                //  **転送の先は、トークンの応答の形の JSON を返す**（部品が、本文を読む前に辿ったことで断ることを測る）。
                string movedUrl = probe.Serve("/moved/token", "application/json",
                    "{\"access_token\":\"rt658\",\"token_type\":\"Bearer\",\"expires_in\":60}");
                string tokenUrl = probe.Redirect("/token", 307, movedUrl);

                try
                {
                    r.Step("(1) 管理画面で、Token の口を、307 で別のパスへ送り直すテストの受け口（http://127.0.0.1:<ポート>/token）にした OIDC の上流の行を足す（認可の口・UserInfo の口は上流のもの）");

                    HttpResponseMessage create = await IdFederationAdmin.CreateAsync(
                        admin, testKey, "oidc",
                        "E2E RT-658 Upstream (redirecting token endpoint)", "",
                        new Dictionary<string, string>()
                        {
                            { "ClientID", clientId },
                            { "ClientSecret", clientSecret },
                            { "Issuer", issuer },
                            { "AuthorizeEndpoint", upstream.TrimEnd('/') + "/authorize" },
                            { "TokenEndpoint", tokenUrl },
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
                        client, TestEnv.TestUserName(targetKey), testKey);

                    r.Verify("上流は認可コードを返す（上流の行の認可の口とクライアントは正しい）", fed.Authorized,
                        "code あり", fed.Authorized ? "あり（値は伏せる）" : "**無し**");

                    Assert.True(fed.Authorized, "前提: 上流が認可コードを返すこと");

                    r.Step("(3) 下流は Token の口へ送り、307 を受ける。転送の先へは送り直さず、下流の戻りは、エラーの画面を出す");

                    r.Verify("下流が Token の口へ送った（測りたい分岐に届いた）", probe.HitsUnder("/token") >= 1,
                        "1 回以上", probe.HitsUnder("/token") + " 回");

                    //  **転送の先に要求が届かない**（以前は、307 で本文ごと送り直し、#658 の RT-658.1 が 1 回を観測した）。
                    r.VerifyEqual("転送の先（/moved/token）に届いた要求の数（追わない）", "0 回",
                        probe.HitsUnder("/moved/") + " 回");

                    int status = fed.Callback == null ? 0 : (int)fed.Callback.StatusCode;
                    string location = fed.Callback?.Headers.Location?.ToString() ?? "";

                    r.VerifyEqual("下流の戻りの状態コード（エラーの画面。以前は 500、net48 は例外の画面への 302）", "200",
                        status + (location == "" ? "" : "（Location: " + location + "）"));

                    bool signedIn = await IdFederation.IsSignedInAsync(client);

                    r.Verify("下流にサインインしていない", !signedIn,
                        "サインインしない", signedIn ? "**サインインした**" : "サインインしていない");

                    //  **断った理由を、操作ログで確かめる**（ほかの理由で断られて「通って」いないか。QUALITY.md 4 節）。
                    //    **ログを読めない配備では、理由の確かめだけを観測に落とす**（SiteLog の約束）。
                    SiteLog.Refusal refusal = await SiteLog.IdFederationResponseRefusalAsync(client.Config, testKey);

                    if (refusal.Readable)
                    {
                        r.VerifyEqual("操作ログの断った理由（追わずに受けた 3xx の応答を、読めない応答として断った）", "Unreadable", refusal.Shown);
                    }
                    else
                    {
                        r.Observe("操作ログの断った理由", "読めない（" + refusal.WhyUnreadable + "）");
                    }
                }
                finally
                {
                    await IdFederationAdmin.DeleteAsync(admin, testKey);
                }

                r.Done();
            }
        }

        #endregion
    }
}
