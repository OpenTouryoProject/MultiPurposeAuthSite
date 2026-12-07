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
//* クラス名        ：IdTokenHintTests
//* クラス日本語名  ：RT-476 認可エンドポイントは id_token_hint を確かめる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/05  玄人 幸道         新規（#476）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-476 認可エンドポイントは `id_token_hint` を確かめる（OIDC Core 1.0 §3.1.2.1・§3.1.2.2。#476）。
    /// </summary>
    /// <remarks>
    /// **以前は `id_token_hint` を読んでおらず**、ほかの OP のヒントや、別の利用者のヒントでも、今サインインしている利用者で応答していた。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-476.1`** | **自分が出していない ID トークン**（ほかの OP の `iss`・自分の `iss` で別の鍵の署名・OP のアクセス トークン）は `invalid_request` |
    /// | **`RT-476.2`** | **別の利用者のヒント ＋ `prompt=none`** は `login_required`（認可コードを返さない） |
    /// | **`RT-476.3`** | **別の利用者のヒント**は、1 回サインインし直させ、**やり直しても違えば `login_required`** |
    /// | **`RT-476.4`** | 別の利用者のヒントで、**ヒントの利用者でサインインし直せば、認可を続ける** |
    /// | **`RT-476.5`** | **今の利用者のヒント**は通る（`public`・`pairwise` の登録） |
    /// | **`RT-476.6`** | **PAR に預けた `id_token_hint`** も確かめる |
    /// | **`RT-476.7`** | **同意の画面からの送信**でも確かめ直す（送信先のクエリのヒントを差し替える） |
    /// </remarks>
    public class IdTokenHintTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdTokenHintTests(ITestOutputHelper output) : base(output) { }

        #region RT-476.1

        /// <summary>RT-476.1 自分が出していない ID トークンのヒントは invalid_request</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47601_自分が出していないIDトークンのヒントは断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                TestReport r = this.Report("RT-476.1",
                    "**自分が出していない ID トークン**（OP のアクセス トークンを含む）を `id_token_hint` にした認可要求は、`invalid_request` を返す（認可コードを返さない）",
                    "**OP は、`id_token_hint` の ID トークンを自分が出したかを確かめる**（OIDC Core 1.0 §3.1.2.2 の MUST）。"
                    + "**以前は `id_token_hint` を読んでおらず、ほかの OP の ID トークンをヒントにした `prompt=none` にも認可コードを返していた。**"
                    + "適合性テストの `oidcc-id-token-hint` は、正しいヒントで成功することだけを測る。",
                    "OIDC Core 1.0 §3.1.2.2 / #476");

                r.Target("GET /authorize（サインイン済み。prompt=none。client_name=" + KnownClients.TestClient + "）");

                await Flows.EnsureConsentAsync(client, reg);

                string issuer = await client.IssuerAsync();

                //  **OP が出したアクセス トークン**（ID トークンではない。同じ鍵で署名している）。
                JsonResponse own = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.TestClient);

                Assert.False(string.IsNullOrEmpty(own.AccessToken), "前提: access_token が返ること");

                foreach (KeyValuePair<string, string> c in new Dictionary<string, string>()
                {
                    { "ほかの OP の iss（https://evil.example）・RP の鍵の署名", IdTokenHintTests.Forged(client, "https://evil.example", reg.ClientId) },
                    { "自分の iss・RP の鍵の署名（OP の鍵ではない）", IdTokenHintTests.Forged(client, issuer, reg.ClientId) },
                    { "OP が出したアクセス トークン（ID トークンではない）", own.AccessToken }
                })
                {
                    r.Step("ヒント：" + c.Key);

                    string hint = c.Value;

                    AuthZResponse authz = await client.AuthorizeAsync(
                        IdTokenHintTests.Parameters(reg, "state-rt47601", "none", hint));

                    r.Verify(c.Key + "：認可コードを返さない", string.IsNullOrEmpty(authz.Code),
                        "code なし", string.IsNullOrEmpty(authz.Code) ? "なし" : "**発行された**");

                    r.VerifyEqual(c.Key + "：error", "invalid_request", authz.Get("error") ?? "（無し）");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-476.2

        /// <summary>RT-476.2 別の利用者のヒントに prompt=none なら login_required</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47602_別の利用者のヒントにprompt_noneならlogin_required(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                TestReport r = this.Report("RT-476.2",
                    "**別の利用者の ID トークン**を `id_token_hint` にした `prompt=none` の認可要求は、`login_required` を返す（認可コードを返さない）",
                    "**OP は、特定の利用者を求める要求に、違う利用者の ID トークン・アクセス トークンを返さない**（OIDC Core 1.0 §3.1.2.2 の MUST NOT）。"
                    + "**`prompt=none` では利用者とやり取りできないので、`login_required`**（§3.1.2.1）。"
                    + "**以前は、ヒントの利用者を見ずに、今サインインしている利用者の認可コードを返していた。**",
                    "OIDC Core 1.0 §3.1.2.1 / §3.1.2.2 / #476");

                r.Target("GET /authorize（" + TestEnv.TestUserName(targetKey) + " でサインイン済み。id_token_hint は "
                    + TestEnv.SecondUserName(targetKey) + " の ID トークン。prompt=none）");

                await Flows.EnsureConsentAsync(client, reg);

                r.Step("(1) 別の利用者の ID トークンを得る");

                string hint = await this.SecondUserIdTokenAsync(targetKey);

                r.Step("(2) その ID トークンをヒントにして、prompt=none で認可を要求する");

                AuthZResponse authz = await client.AuthorizeAsync(
                    IdTokenHintTests.Parameters(reg, "state-rt47602", "none", hint));

                r.Verify("認可コードを返さない", string.IsNullOrEmpty(authz.Code),
                    "code なし", string.IsNullOrEmpty(authz.Code) ? "なし" : "**発行された**（別の利用者のヒントなのに、今の利用者の認可コード）");

                r.VerifyEqual("error", "login_required", authz.Get("error") ?? "（無し）");

                r.Done();
            }
        }

        #endregion

        #region RT-476.3

        /// <summary>RT-476.3 別の利用者のヒントは、1 回サインインし直させ、やり直しても違えば login_required</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47603_別の利用者のヒントはサインインし直させ違えばlogin_required(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                TestReport r = this.Report("RT-476.3",
                    "**別の利用者の ID トークン**を `id_token_hint` にした認可要求（`prompt=none` でない）は、**1 回サインインし直させ**、"
                    + "**やり直しても別の利用者なら `login_required`** を返す",
                    "**ヒントの利用者が「この要求の結果サインインすれば」成功を返し、そうでなければエラーを返す**（OIDC Core 1.0 §3.1.2.1 の MUST）。"
                    + "**サインインし直す機会は 1 回**（再認証の印で、繰り返さない。#476 で決めた）。",
                    "OIDC Core 1.0 §3.1.2.1 / #476");

                r.Target("GET /authorize（" + TestEnv.TestUserName(targetKey) + " でサインイン済み。id_token_hint は "
                    + TestEnv.SecondUserName(targetKey) + " の ID トークン）");

                await Flows.EnsureConsentAsync(client, reg);

                string hint = await this.SecondUserIdTokenAsync(targetKey);
                Dictionary<string, string> q = IdTokenHintTests.Parameters(reg, "state-rt47603", null, hint);

                r.Step("(1) 別の利用者の ID トークンをヒントにして、認可を要求する");

                AuthZResponse first = await client.AuthorizeAsync(q);

                r.Verify("認可コードを返さない", string.IsNullOrEmpty(first.Code),
                    "code なし", string.IsNullOrEmpty(first.Code) ? "なし" : "**発行された**");

                r.Verify("サインインし直す経路へ送られる（同じ認可の URL へ戻される）",
                    !string.IsNullOrEmpty(first.Location) && first.Location.Contains("/authorize"),
                    "/authorize へ戻る", first.Location ?? first.ToString());

                r.Step("(2) 同じ（ヒントと違う）利用者でサインインし直し、同じ認可を要求する");

                await client.SignInAsync(null, force: true);

                AuthZResponse second = await client.AuthorizeAsync(q);

                r.Verify("認可コードを返さない", string.IsNullOrEmpty(second.Code),
                    "code なし", string.IsNullOrEmpty(second.Code) ? "なし" : "**発行された**");

                r.VerifyEqual("error（繰り返さずに断る）", "login_required", second.Get("error") ?? "（無し）");

                r.Done();
            }
        }

        #endregion

        #region RT-476.4

        /// <summary>RT-476.4 ヒントの利用者でサインインし直せば、認可を続ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47604_ヒントの利用者でサインインし直せば認可を続ける(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                TestReport r = this.Report("RT-476.4",
                    "別の利用者の ID トークンを `id_token_hint` にした認可要求で、**ヒントの利用者でサインインし直せば、認可を続ける**（認可コードを返す）",
                    "**ヒントの利用者が「この要求の結果サインインすれば」成功を返す**（OIDC Core 1.0 §3.1.2.1）。"
                    + "**返す認可コードは、ヒントの利用者のもの**（トークンの `sub` がヒントと同じ）。",
                    "OIDC Core 1.0 §3.1.2.1 / #476");

                r.Target("GET /authorize（" + TestEnv.TestUserName(targetKey) + " でサインイン済み。id_token_hint は "
                    + TestEnv.SecondUserName(targetKey) + " の ID トークン）");

                string hint = await this.SecondUserIdTokenAsync(targetKey);
                Dictionary<string, string> q = IdTokenHintTests.Parameters(reg, "state-rt47604", null, hint);

                r.Step("(1) 別の利用者の ID トークンをヒントにして、認可を要求する（サインインし直す経路へ送られる）");

                AuthZResponse first = await client.AuthorizeAsync(q);

                r.Verify("前提：サインインし直す経路へ送られる",
                    string.IsNullOrEmpty(first.Code) && !string.IsNullOrEmpty(first.Location) && first.Location.Contains("/authorize"),
                    "/authorize へ戻る", first.Location ?? first.ToString());

                r.Step("(2) ヒントの利用者でサインインし直し、同じ認可を要求する");

                await client.SignInAsync(TestEnv.SecondUserName(targetKey), force: true);

                AuthZResponse second = await client.AuthorizeAndGrantAsync(q);

                r.Verify("認可コードを返す", !string.IsNullOrEmpty(second.Code),
                    "code あり", string.IsNullOrEmpty(second.Code) ? "**無い**（" + second.ToString() + "）" : "あり（値は伏せる）");

                Assert.False(string.IsNullOrEmpty(second.Code), "前提: 認可コードが返ること");

                JsonResponse token = await Flows.ExchangeCodeAsync(client, reg, second.Code, reg.RedirectUri);

                r.VerifyEqual("ID トークンの sub は、ヒントの sub と同じ",
                    Jwt.String(Jwt.Payload(hint), "sub") ?? "（ヒントに無し）",
                    string.IsNullOrEmpty(token.IdToken) ? "（ID トークンが無い）" : (Jwt.String(Jwt.Payload(token.IdToken), "sub") ?? "（無し）"));

                r.Done();
            }
        }

        #endregion

        #region RT-476.5

        /// <summary>RT-476.5 今の利用者のヒントは通る（public・pairwise）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47605_今の利用者のヒントは通る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-476.5",
                    "**今サインインしている利用者の ID トークン**を `id_token_hint` にした `prompt=none` の認可要求は、認可コードを返す"
                    + "（`subject_types` が `public` の登録と `pairwise` の登録）",
                    "**ヒントの利用者がサインインしていれば、成功を返す**（OIDC Core 1.0 §3.1.2.1）。"
                    + "**ヒントの `sub` から、`aud` の登録の `subject_types` に従って利用者を引く**ので、`pairwise` の `sub`（PPID）でも照合できる（OIDC Core 1.0 §8.1）。",
                    "OIDC Core 1.0 §3.1.2.1 / §8.1 / #476");

                // **TestClient_5（pairwise）は構成ファイルに無い**（test.ps1 -Launch が差し込む）。
                foreach (ClientRegistration reg in new[]
                {
                    Flows.Registration(client, KnownClients.TestClient),
                    Flows.InjectedRegistration(client, KnownClients.TestClient_5)
                })
                {
                    string label = (reg.ClientId == Flows.Registration(client, KnownClients.TestClient).ClientId)
                        ? KnownClients.TestClient + "（public）" : KnownClients.TestClient_5 + "（pairwise）";

                    r.Step(label + "：ID トークンを得て、それをヒントにして prompt=none で認可を要求する");

                    AuthZResponse authz = await Flows.AuthorizeCodeAsync(client, reg, "openid email", "state-rt47605", "nonce-rt47605", reg.RedirectUri);

                    Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが返ること（" + label + "）");

                    JsonResponse token = await Flows.ExchangeCodeAsync(client, reg, authz.Code, reg.RedirectUri);

                    Assert.False(string.IsNullOrEmpty(token.IdToken), "前提: ID トークンが返ること（" + label + "）");

                    AuthZResponse hinted = await client.AuthorizeAsync(
                        IdTokenHintTests.Parameters(reg, "state-rt47605", "none", token.IdToken));

                    r.Verify(label + "：認可コードを返す", !string.IsNullOrEmpty(hinted.Code),
                        "code あり", string.IsNullOrEmpty(hinted.Code) ? "**無い**（" + hinted.ToString() + "）" : "あり（値は伏せる）");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-476.6

        /// <summary>RT-476.6 PAR に預けた id_token_hint も確かめる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47606_PARに預けたid_token_hintも確かめる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                TestReport r = this.Report("RT-476.6",
                    "**PAR に預けた `id_token_hint`**（別の利用者の ID トークン。`prompt=none`）も確かめ、`login_required` を返す",
                    "**Request Object（PAR・`/ros`）が在ると、外側のパラメタではなく、預けた値で認可を続ける。**"
                    + "**`id_token_hint` も預けた値を確かめる**（OIDC Core 1.0 §3.1.2.2。RFC 9126 §4）。",
                    "OIDC Core 1.0 §3.1.2.2 / RFC 9126 §4 / #476");

                r.Target("POST /par（client_name=" + KnownClients.TestClient + "。id_token_hint は "
                    + TestEnv.SecondUserName(targetKey) + " の ID トークン。prompt=none）→ GET /authorize?request_uri=…");

                await Flows.EnsureConsentAsync(client, reg);

                string hint = await this.SecondUserIdTokenAsync(targetKey);

                r.Step("(1) id_token_hint を付けた認可要求を、PAR に預ける");

                Dictionary<string, string> pushedParams = IdTokenHintTests.Parameters(reg, "state-rt47606", "none", hint);

                JsonResponse par = await client.PostJsonWithBasicAuthAsync("/par", pushedParams, reg.ClientId, reg.ClientSecret);

                string requestUri = par.String("request_uri");

                r.Verify("前提：request_uri が返る", !string.IsNullOrEmpty(requestUri),
                    "urn:… が返る", string.IsNullOrEmpty(requestUri) ? "**返らない**（" + par.ToString() + "）" : "返った");

                Assert.False(string.IsNullOrEmpty(requestUri), "前提: /par に預けられること");

                r.Step("(2) request_uri で認可を要求する");

                AuthZResponse authz = await client.AuthorizeAsync(new Dictionary<string, string>()
                {
                    { "client_id", reg.ClientId },
                    { "request_uri", requestUri }
                });

                r.Verify("認可コードを返さない", string.IsNullOrEmpty(authz.Code),
                    "code なし", string.IsNullOrEmpty(authz.Code) ? "なし" : "**発行された**");

                r.VerifyEqual("error", "login_required", authz.Get("error") ?? "（無し）");

                r.Done();
            }
        }

        #endregion

        #region RT-476.7

        /// <summary>RT-476.7 同意の画面からの送信でも id_token_hint を確かめ直す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47607_同意の画面からの送信でもid_token_hintを確かめ直す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                TestReport r = this.Report("RT-476.7",
                    "**同意の画面からの送信**（`<認可の口>/consent`）でも `id_token_hint` を確かめ直し、別の利用者のヒントなら `login_required`、"
                    + "自分が出していないヒントなら `invalid_request` を返す（認可コードを返さない）",
                    "**同意の送信の口は、認可要求のクエリを読み直して認可コードを出す**（#359）。"
                    + "**GET の口で確かめた後に、送信先のクエリのヒントが変わっても、違う利用者の認可コードを返さない**（OIDC Core 1.0 §3.1.2.2 の MUST NOT）。"
                    + "**ここではサインインし直させない**（やり直しは GET の口が受け持つ）。",
                    "OIDC Core 1.0 §3.1.2.2 / #476");

                r.Target("POST /authorize/consent（" + TestEnv.TestUserName(targetKey) + " でサインイン済み。送信先のクエリの id_token_hint を差し替える）");

                await Flows.EnsureConsentAsync(client, reg);

                r.Step("(1) 今の利用者の ID トークンをヒントにして、prompt=consent で同意の画面を出す");

                JsonResponse own = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.TestClient);

                Assert.False(string.IsNullOrEmpty(own.IdToken), "前提: ID トークンが返ること");

                AuthZResponse screen = await client.AuthorizeAsync(
                    IdTokenHintTests.Parameters(reg, "state-rt47607", "consent", own.IdToken));

                r.Verify("前提：同意の画面が出る", screen.NeedsConsent,
                    "同意の画面", screen.NeedsConsent ? "同意の画面" : "**" + screen.ToString() + "**");

                Assert.True(screen.NeedsConsent, "前提: 同意の画面が出ること");

                string action = IdPClient.ConsentFormUrl(screen);
                string antiforgery = Html.Antiforgery(screen.Body);

                Assert.True(action.Contains(own.IdToken), "前提: 送信先のクエリに id_token_hint が在ること");

                foreach (KeyValuePair<string, string[]> c in new Dictionary<string, string[]>()
                {
                    { "別の利用者の ID トークン", new[] { await this.SecondUserIdTokenAsync(targetKey), "login_required" } },
                    { "自分が出していない ID トークン", new[] { IdTokenHintTests.Forged(client, "https://evil.example", reg.ClientId), "invalid_request" } }
                })
                {
                    r.Step("(2) 送信先のクエリのヒントを「" + c.Key + "」に差し替えて、「許可」を送る");

                    HttpResponseMessage post = await client.PostFormAsync(action.Replace(own.IdToken, c.Value[0]),
                        new Dictionary<string, string>()
                        {
                            { "__RequestVerificationToken", antiforgery },
                            { "submit.Grant", "Grant" }
                        });
                    AuthZResponse authz = await IdPClient.ToAuthZResponseAsync(post);

                    r.Verify(c.Key + "：認可コードを返さない", string.IsNullOrEmpty(authz.Code),
                        "code なし", string.IsNullOrEmpty(authz.Code) ? "なし" : "**発行された**");

                    r.VerifyEqual(c.Key + "：error", c.Value[1], authz.Get("error") ?? "（無し）");
                }

                r.Done();
            }
        }

        #endregion

        /// <summary>別の利用者（SecondUserName）の ID トークンを、TestClient で得る</summary>
        private async Task<string> SecondUserIdTokenAsync(string targetKey)
        {
            using (IdPClient other = await this.SignedInClientAsync(targetKey, TestEnv.SecondUserName(targetKey)))
            {
                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(other, KnownClients.TestClient);

                Assert.False(string.IsNullOrEmpty(token.IdToken), "前提: 別の利用者の ID トークンが返ること");

                return token.IdToken;
            }
        }

        /// <summary>OP の鍵ではない鍵（RP の RSA の鍵）で作った、ID トークンの形の JWT</summary>
        private static string Forged(IdPClient client, string iss, string aud)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            return JwsSigner.SignRS256(client, new Dictionary<string, object>()
            {
                { "iss", iss },
                { "sub", "someone-else" },
                { "aud", aud },
                { "iat", now },
                { "exp", now + 300 }
            });
        }

        /// <summary>認可要求のパラメタ（code。prompt は null なら付けない）</summary>
        private static Dictionary<string, string> Parameters(ClientRegistration reg, string state, string prompt, string idTokenHint)
        {
            Dictionary<string, string> q = new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid email" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "id_token_hint", idTokenHint }
            };

            if (prompt != null)
            {
                q.Add("prompt", prompt);
            }

            return q;
        }
    }
}
