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
//* クラス名        ：RequirementTests
//* クラス日本語名  ：RT-469 仕様の要求の一覧（ANALYSIS-IdP.requirement.md）で、測るテストが無かった要求
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/04  玄人 幸道         新規（#469 の作業 5）
//*  2026/12/05  玄人 幸道         RT-469.2 の観点を、ヘッダを付けるのがグローバルなフィルタになったことに合わせた（#475）
//*  2026/12/08  玄人 幸道         fapi_ciba の /ciba_authz・CIBA のトークン要求を client_assertion で認証する（fapi_ciba は MTLS か private_key_jwt に限る。#501）
//*  2026/12/13  玄人 幸道         RT-487.1（PAR は、登録に無い redirect_uri を、認証したクライアントからも受けない）を足した（#487）
//*  2026/12/13  玄人 幸道         RT-487.2（JARM の response_mode とトークンを含む応答：query.jwt を断る・jwt は fragment・expires_in は数値）を足した（#487）
//*  2026/12/14  玄人 幸道         RT-487.5（PKCE のダウングレード：code_challenge の無い code に code_verifier を送ると断る）・RT-487.6（refresh_token の更新で scope を広げない）を足した（#487）
//*  2026/12/20  玄人 幸道         アクセス トークンの範囲を、独自の scopes ではなく scope から読むようにした（#589）
//*  2026/12/30  玄人 幸道         RT-487.6 で、元の認可に無い scope を足した更新を invalid_scope で断ることを確かめる（更新の要求の scope を読むようにした。#632）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-469 仕様の要求の一覧（`ANALYSIS-IdP.requirement.md`）で、**測るテストが無かった要求**（#469 の作業 5）。
    /// </summary>
    /// <remarks>
    /// **要求の ID（`REQ-…`）ごとに 1 つ**。要求の一覧の「E2E・単体」の列から、ここを指す。
    ///
    /// | | 要求 | 測ること |
    /// |---|---|---|
    /// | **`RT-469.1`** | `REQ-FAPI2-SP-5.2.3-3` | **`/authorize` に CORS を付けない**（許したオリジンにも、許していないオリジンにも） |
    /// | **`RT-469.2`** | `REQ-OIDC-3.1.2.3-3` | **サインインの画面は、ほかのサイトの枠に入らず、フォームに偽造防止のトークンを持つ** |
    /// | **`RT-469.4`** | `REQ-OIDC-9-4` | **クライアント認証の JWT の知らないクレームは無視する**（認証が通る） |
    /// | **`RT-469.5`** | `REQ-OIDC-12.2-3`・`12.2-4` | **更新で出す ID トークンの `auth_time`・`nonce` は、元の ID トークンと同じ** |
    /// | **`RT-469.7`** | `REQ-FAPI2-SP-5.3.2.2-12` | **fapi2 の登録の PAR の `expires_in` は 600 秒未満** |
    /// | **`RT-469.8`** | `REQ-FAPI2-MS-5.3.1-5` | **ヘッダの `typ` が `oauth-authz-req+jwt` の Request Object を受ける**（fapi2 の PAR） |
    /// | **`RT-487.1`** | `REQ-PAR-7.2-1` | **PAR は、登録に無い `redirect_uri` を、認証したクライアントからも、秘密を持たないクライアントからも受けない**（#487） |
    /// | **`RT-487.2`** | `REQ-JARM-2.3.1-1`・`REQ-JARM-2.3.4-1`・`REQ-JARM-2.1-3` | **トークンを含む応答（Hybrid）は、暗号化しない `query.jwt` で返さず、`jwt` は `fragment.jwt` で返し、JWT の `expires_in` の型は観測**（未修正の不適合 OpenTouryo#797。#487） |
    /// | **`RT-487.5`** | `REQ-RFC9700-2.1.1-3` | **code_challenge を送らなかった認可の code に、code_verifier を送るトークン要求は `invalid_grant` で断る**（PKCE のダウングレード。#487） |
    /// | **`RT-487.6`** | `REQ-RFC9700-4.14.2-2` | **refresh_token の更新の要求に scope を足しても、元の範囲で出す**（#487） |
    /// | **`RT-469.6`** | `REQ-CIBA-7.2-4` | **CIBA の認証要求の知らないパラメタは無視する**（`RequirementCibaTests`。認証デバイスのテストと順に流す） |
    ///
    /// **仕様と合わないと分かった要求は、ここに入れずに起票する**（#469 で決めた。直す Issue で `RT-<Issue>` として入れる）。
    /// </remarks>
    public class RequirementTests : TargetTestBase
    {
        /// <summary>許していないオリジン</summary>
        private const string Evil = "https://evil.example";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public RequirementTests(ITestOutputHelper output) : base(output) { }

        #region RT-469.1

        /// <summary>RT-469.1 /authorize に CORS を付けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46901_authorizeにCORSを付けない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-469.1",
                    "`/authorize` は、**どのオリジンにも CORS を許さない**（ほかの口で許しているオリジンにも）",
                    "**認可エンドポイントはブラウザの画面の移動で使う口で、ほかのオリジンのスクリプトから読ませる口ではない。**"
                    + "FAPI 2.0 は、認可エンドポイントに CORS を使わないことを求める。"
                    + "`RT-265.1` は `/token`・`/userinfo` などの口を測るが、`/authorize` は測っていなかった。",
                    "FAPI 2.0 Security Profile §5.2.3 / #469");

                //  **`RT-265.1` と同じ導出のオリジン**（public クライアントの redirect_uri から導く。#265）。
                string clientId = client.Config.FindClientIdByName(KnownClients.AuthenticationDeviceWeb);
                string registered = string.IsNullOrEmpty(clientId)
                    ? null : client.Config.GetClientAttribute(clientId, "redirect_uri_code");

                Skip.If(string.IsNullOrEmpty(registered) || !Uri.TryCreate(registered, UriKind.Absolute, out Uri _),
                    "client_name=" + KnownClients.AuthenticationDeviceWeb + " の redirect_uri_code が無い（許すオリジンを導けない）。");

                string allowed = new Uri(registered).GetLeftPart(UriPartial.Authority);

                r.Target("GET・POST（プリフライト） /authorize / Origin=" + allowed + "（ほかの口で許すオリジン）・" + RequirementTests.Evil);

                string query = IdPClient.BuildQuery(new Dictionary<string, string>()
                {
                    { "response_type", "code" },
                    { "client_id", Flows.Registration(client, KnownClients.MvcSample).ClientId },
                    { "scope", "openid" },
                    { "state", "s469" }
                });

                foreach (string origin in new[] { allowed, RequirementTests.Evil })
                {
                    r.Step("Origin=" + origin + " で GET /authorize と、POST のプリフライト");

                    HttpResponseMessage get = await client.GetWithOriginAsync("/authorize?" + query, origin);
                    HttpResponseMessage pre = await client.PreflightAsync("/authorize", origin, "POST");

                    r.VerifyEqual("GET の Access-Control-Allow-Origin（Origin=" + origin + "）",
                        "（無し）", RequirementTests.Shown(IdPClient.AllowOrigin(get)));

                    r.VerifyEqual("プリフライトの Access-Control-Allow-Origin（Origin=" + origin + "）",
                        "（無し）", RequirementTests.Shown(IdPClient.AllowOrigin(pre)));
                }

                r.Done();
            }
        }

        #endregion

        #region RT-469.2

        /// <summary>RT-469.2 サインインの画面は、ほかのサイトの枠に入らず、偽造防止のトークンを持つ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46902_サインインの画面はクリックジャッキングとCSRFを防ぐ(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-469.2",
                    "**サインインの画面**は、ほかのサイトの枠（`iframe`）に入れさせず（`X-Frame-Options` か CSP の `frame-ancestors`）、"
                    + "フォームに偽造防止のトークンを持つ",
                    "**OP は、利用者とやり取りする画面で、CSRF とクリックジャッキングを防ぐ**（OIDC Core 1.0 §3.1.2.3）。"
                    + "**画面の応答すべてに、グローバルなフィルタ（`FrameOptionsFilter`）が付ける**（#475。以前は偽造防止の部品の既定に任せていた）。"
                    + "**サインインの後の画面は `RT-475.1`・`.2` が測る。**",
                    "OIDC Core 1.0 §3.1.2.3 / #469");

                r.Target("GET /Account/Login（未サインイン）");

                r.Step("(1) サインインの画面");

                HttpResponseMessage login = await client.GetAsync("/Account/Login");
                RequirementTests.VerifyFramingAndCsrf(r, "サインインの画面", login, await login.Content.ReadAsStringAsync());

                r.Done();
            }
        }

        /// <summary>枠に入れさせない指定と、偽造防止のトークンを確かめる</summary>
        private static void VerifyFramingAndCsrf(TestReport r, string what, HttpResponseMessage res, string body)
        {
            string xfo = res.Headers.TryGetValues("X-Frame-Options", out IEnumerable<string> v1) ? string.Join(",", v1) : null;
            string csp = res.Headers.TryGetValues("Content-Security-Policy", out IEnumerable<string> v2) ? string.Join(",", v2) : null;

            bool framing = (xfo != null && (xfo.Equals("DENY", StringComparison.OrdinalIgnoreCase)
                    || xfo.Equals("SAMEORIGIN", StringComparison.OrdinalIgnoreCase)))
                || (csp != null && csp.IndexOf("frame-ancestors", StringComparison.OrdinalIgnoreCase) >= 0);

            r.Verify(what + "：ほかのサイトの枠に入れさせない（X-Frame-Options か CSP の frame-ancestors）", framing,
                "DENY・SAMEORIGIN か frame-ancestors",
                "X-Frame-Options=" + (xfo ?? "（無し）") + " / Content-Security-Policy=" + (csp ?? "（無し）"));

            string token = Html.Antiforgery(body);

            r.Verify(what + "：フォームに偽造防止のトークン（__RequestVerificationToken）が在る", !string.IsNullOrEmpty(token),
                "在る", string.IsNullOrEmpty(token) ? "**無い**" : "在る（値は伏せる）");
        }

        #endregion

        #region RT-469.4

        /// <summary>RT-469.4 クライアント認証の JWT の知らないクレームは無視する</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46904_client_assertionの知らないクレームは無視する(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);

                TestReport r = this.Report("RT-469.4",
                    "**知らないクレームを足した `client_assertion`** でも、クライアント認証が通る",
                    "**OP は、クライアント認証の JWT の知らないクレームを無視する**（OIDC Core 1.0 §9 の MUST）。"
                    + "**断ると、クレームを足す RP（ベンダーの拡張など）が繋がらない。**",
                    "OIDC Core 1.0 §9 / #469");

                r.Target("client_name=" + KnownClients.TestClient_24 + "（normal。private_key_jwt）");

                r.Step("(1) 認可コードを得る");

                AuthZResponse authz = await Flows.AuthorizeCodeAsync(client, reg, "openid", "s469", "n469", reg.RedirectUri);

                Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが返ること（" + authz.ToString() + "）");

                r.Step("(2) 知らないクレーム（x_e2e_unknown）を足した client_assertion で引き換える");

                long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

                string assertion = JwsSigner.SignRS256(client, new Dictionary<string, object>()
                {
                    { "iss", reg.ClientId },
                    { "sub", reg.ClientId },
                    { "aud", client.Issuer() },
                    { "jti", Guid.NewGuid().ToString("N") },
                    { "iat", now },
                    { "exp", now + 300 },
                    { "x_e2e_unknown", "rt469" }
                });

                JsonResponse token = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "authorization_code" },
                    { "code", authz.Code },
                    { "redirect_uri", reg.RedirectUri },
                    { "client_id", reg.ClientId },
                    { "client_assertion", assertion },
                    { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
                });

                r.VerifyEqual("HTTP 200", "200", ((int)token.StatusCode).ToString());

                r.Verify("access_token が返る", !string.IsNullOrEmpty(token.AccessToken),
                    "返る", token.AccessToken == null ? "**返らない**（" + token.ToString() + "）" : "返った（値は伏せる）");

                r.Done();
            }
        }

        #endregion

        #region RT-469.5

        /// <summary>RT-469.5 更新で出す ID トークンの auth_time・nonce は、元の ID トークンと同じ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46905_更新で出すIDトークンのauth_timeとnonceは元と同じ(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                TestReport r = this.Report("RT-469.5",
                    "refresh_token で出し直す ID トークンの **`auth_time` は元の認証の時刻のまま**で、**`nonce` は入れるなら元の値**",
                    "**更新は、利用者の認証をやり直さない。**したがって `auth_time` は元の認証の時刻である（OIDC Core 1.0 §12.2 の MUST）。"
                    + "**`nonce` は、入れるなら元の ID トークンと同じ値**（同 §12.2。入れなくてもよい）。",
                    "OIDC Core 1.0 §12.2 / #469");

                r.Target("client_name=" + KnownClients.MvcSample + "（max_age を付けた認可コード フロー → refresh_token）");

                r.Step("(1) max_age を付けて認可し、引き換える（auth_time を入れさせる）");

                AuthZResponse authz = await Flows.AuthorizeCodeAsync(client, reg, "openid email", "s469", "n469", reg.RedirectUri,
                    new Dictionary<string, string>() { { "max_age", "3600" } });

                Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが返ること（" + authz.ToString() + "）");

                JsonResponse first = await Flows.ExchangeCodeAsync(client, reg, authz.Code, reg.RedirectUri);
                string refreshToken = first.String("refresh_token");

                Skip.If(string.IsNullOrEmpty(refreshToken) || string.IsNullOrEmpty(first.String("id_token")),
                    "refresh_token か id_token が返らない（" + first.ToString() + "）。");

                JsonElement p1 = Jwt.Payload(first.String("id_token"));

                r.Step("(2) 1 秒以上あけて、refresh_token で更新する");

                await Task.Delay(1500);

                JsonResponse second = await Flows.RefreshAsync(client, reg, refreshToken);

                Skip.If(string.IsNullOrEmpty(second.String("id_token")),
                    "更新の応答に id_token が無い（" + second.ToString() + "）。");

                JsonElement p2 = Jwt.Payload(second.String("id_token"));

                r.VerifyEqual("更新の ID トークンの auth_time は、元と同じ",
                    RequirementTests.Raw(p1, "auth_time"), RequirementTests.Raw(p2, "auth_time"));

                if (Jwt.Has(p2, "nonce"))
                {
                    r.VerifyEqual("更新の ID トークンに nonce を入れるなら、元と同じ", Jwt.String(p1, "nonce"), Jwt.String(p2, "nonce"));
                }
                else
                {
                    r.Note("更新の ID トークンは nonce を入れていない（§12.2 は入れなくてもよい）。");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-469.7・RT-469.8

        /// <summary>RT-469.7 fapi2 の登録の PAR の expires_in は 600 秒未満</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46907_fapi2のPARのexpires_inは600秒未満(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-469.7",
                    "fapi2 の登録の /par が返す expires_in（request_uri の有効期間）は、600 秒未満",
                    "**FAPI 2.0 は、PAR の `request_uri` の有効期間を 600 秒未満にすることを求める**"
                    + "（有効期間は設定 `RequestObjectExpireTimeSpanFromSeconds` の 1 つで決まる。既定は 300 秒）。",
                    "FAPI 2.0 Security Profile §5.3.2.2 / #469");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_32);

                r.Target("POST /par（client_name=" + KnownClients.TestClient_32 + "。fapi2。private_key_jwt）");

                r.Step("(1) fapi2 の登録で、認可要求を PAR に預ける");

                JsonResponse par = await RequirementTests.Fapi2ParAsync(client, reg, "JWT");

                r.VerifyEqual("HTTP 201", "201", ((int)par.StatusCode).ToString());

                long seconds;
                bool parsed = long.TryParse(par.String("expires_in"), out seconds);

                r.Verify("expires_in は 1 以上 600 未満", parsed && 0 < seconds && seconds < 600,
                    "1〜599", "expires_in = " + (par.String("expires_in") ?? "なし"));

                r.Done();
            }
        }

        /// <summary>RT-469.8 typ が oauth-authz-req+jwt の Request Object を受ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46908_typがoauth_authz_req_jwtのRequestObjectを受ける(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-469.8",
                    "ヘッダの typ が oauth-authz-req+jwt の Request Object を、fapi2 の登録の /par が受ける",
                    "**FAPI 2.0 Message Signing は、`typ` が `oauth-authz-req+jwt` の Request Object を受けることを求める**"
                    + "（RFC 9101 §4 が勧める値。**`typ` を `JWT` に限ると、仕様どおりのクライアントが繋がらない**）。",
                    "FAPI 2.0 Message Signing §5.3.1 / RFC 9101 §4 / #469");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_32);

                r.Target("POST /par（client_name=" + KnownClients.TestClient_32 + "。fapi2。Request Object は PS256・typ=oauth-authz-req+jwt）");

                r.Step("(1) typ=oauth-authz-req+jwt の Request Object を PAR に預ける");

                JsonResponse par = await RequirementTests.Fapi2ParAsync(client, reg, "oauth-authz-req+jwt");

                r.VerifyEqual("HTTP 201", "201", ((int)par.StatusCode).ToString());

                r.Verify("request_uri が返る", !string.IsNullOrEmpty(par.String("request_uri")),
                    "返る", string.IsNullOrEmpty(par.String("request_uri")) ? "**返らない**（" + par.ToString() + "）" : "返った");

                r.Done();
            }
        }

        /// <summary>fapi2 の登録（private_key_jwt）で、PS256 の Request Object を PAR に預ける</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="typ">Request Object のヘッダの typ</param>
        /// <returns>応答</returns>
        /// <remarks>`FapiRedirectUriRequiredTests` の部品と同じ形（S256 の PKCE・redirect_uri・aud は issuer）。typ を選べるようにした。</remarks>
        private static async Task<JsonResponse> Fapi2ParAsync(IdPClient client, ClientRegistration reg, string typ)
        {
            JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");
            string endpoint = discovery.String("pushed_authorization_request_endpoint");
            Assert.False(string.IsNullOrEmpty(endpoint), "前提: PAR の口が広告されていること");

            string issuer = await client.IssuerAsync();
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            string request = JwsSigner.SignPS256(client, new Dictionary<string, object>()
            {
                { "iss", reg.ClientId },
                { "aud", issuer },
                { "client_id", reg.ClientId },
                { "iat", now },
                { "nbf", now },
                { "exp", now + 300 },
                { "jti", Guid.NewGuid().ToString("N") },
                { "response_type", "code" },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid" },
                { "state", "state-rt469" },
                { "nonce", "nonce-rt469" },
                { "code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" },
                { "code_challenge_method", "S256" }
            }, typ);

            string assertion = JwsSigner.SignPS256(client, new Dictionary<string, object>()
            {
                { "iss", reg.ClientId },
                { "sub", reg.ClientId },
                { "aud", issuer },
                { "jti", Guid.NewGuid().ToString("N") },
                { "iat", now },
                { "exp", now + 300 }
            });

            return await client.PostJsonAsync(client.ToLocalUrl(endpoint), new Dictionary<string, string>()
            {
                { "request", request },
                { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" },
                { "client_assertion", assertion }
            });
        }

        #endregion

        #region RT-487.1

        /// <summary>RT-487.1 PAR は、登録に無い redirect_uri を受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48701_PARは登録に無いredirect_uriを受けない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-487.1",
                    "PAR は、登録に無い redirect_uri を、認証したクライアントからも、秘密を持たないクライアントからも受けない（400 ＋ invalid_request。request_uri を返さない）",
                    "**RFC 9126 §7.2 は、PAR で新しい redirect URI を受けるなら、認証したクライアントからだけにすることを求める**"
                    + "（§2.4 の、要求ごとの redirect URI は MAY）。**MPAS は要求ごとの redirect URI を受けず、登録との完全一致だけを通す**"
                    + "（`CheckRedirectUri`）ので、認証したクライアントの要求も断る。"
                    + "**適合性テストの `par-attempt-invalid-redirect_uri` は、net10.0 版の fapi1 の登録だけを測る**ので、両版の normal の登録と、秘密を持たないクライアント（#507）を測る。",
                    "RFC 9126 §7.2 / RFC 9126 §2.1 / RFC 9126 §2.3 / #487");

                ClientRegistration confidential = Flows.Registration(client, KnownClients.TestClient);
                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);
                const string unregistered = "https://attacker.e2e.example/cb";

                r.Target("POST /par（秘密を持つ " + KnownClients.TestClient + " は client_secret_basic、秘密を持たない "
                    + KnownClients.AuthenticationDeviceWeb + " は client_id と PKCE。redirect_uri=" + unregistered + "）");

                r.Step("(1) 秘密を持つクライアントが、登録した redirect_uri で預ける（対照）");

                JsonResponse ok = await client.PostJsonWithBasicAuthAsync(
                    "/par", RequirementTests.ParForm(confidential, confidential.RedirectUri, false),
                    confidential.ClientId, confidential.ClientSecret);

                r.VerifyEqual("(1) HTTP 201", "201", ((int)ok.StatusCode).ToString());

                r.Step("(2) 同じクライアントが、登録に無い redirect_uri で預ける（クライアント認証は通る）");

                JsonResponse ng = await client.PostJsonWithBasicAuthAsync(
                    "/par", RequirementTests.ParForm(confidential, unregistered, false),
                    confidential.ClientId, confidential.ClientSecret);

                RequirementTests.VerifyParRefused(r, "(2)", ng);

                r.Step("(3) 秘密を持たないクライアントが、登録に無い redirect_uri で預ける（PKCE 付き）");

                JsonResponse pubNg = await client.PostJsonAsync("/par", RequirementTests.ParForm(pub, unregistered, true));

                RequirementTests.VerifyParRefused(r, "(3)", pubNg);

                r.Done();
            }
        }

        /// <summary>RT-487.1 の PAR のフォーム</summary>
        /// <param name="reg">クライアント</param>
        /// <param name="redirectUri">redirect_uri</param>
        /// <param name="pkce">PKCE（S256）を付けるか（秘密を持たないクライアントは要る。#507）</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> ParForm(ClientRegistration reg, string redirectUri, bool pkce)
        {
            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", redirectUri },
                { "scope", "openid" },
                { "state", "state-rt487" },
                { "nonce", "nonce-rt487" }
            };

            if (pkce)
            {
                //  RFC 7636 Appendix B の値（引き換えないので、検証子は使わない）
                form["code_challenge"] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
                form["code_challenge_method"] = "S256";
            }

            return form;
        }

        /// <summary>PAR が 400 ＋ invalid_request で断り、request_uri を返さないこと</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">段の名前</param>
        /// <param name="res">PAR の応答</param>
        private static void VerifyParRefused(TestReport r, string label, JsonResponse res)
        {
            string requestUri = res.IsJson ? res.String("request_uri") : null;

            r.VerifyEqual(label + " HTTP 400", "400", ((int)res.StatusCode).ToString());
            r.VerifyEqual(label + " invalid_request", "invalid_request", res.Error ?? "（無い）");
            r.Verify(label + " request_uri を返さない", string.IsNullOrEmpty(requestUri),
                "返さない", "request_uri = " + (requestUri ?? "（無い）"));
        }

        #endregion

        #region RT-487.2

        /// <summary>RT-487.2 JARM の response_mode と、トークンを含む応答</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48702_トークンを含む応答のJARMはquery_jwtで返さない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-487.2",
                    "トークンを含む応答（Hybrid）は、暗号化しない query.jwt では返さず（invalid_request。code・id_token を返さない）、"
                    + "response_mode=jwt は fragment.jwt で返す（JWT の expires_in の型は観測）",
                    "**JARM §2.3.1 は、暗号化しない JWT の `query.jwt` を、`token`・`id_token` を含む response_type に使うことを禁じる**"
                    + "（URL からトークンが漏れる。**MPAS は JARM を暗号化しない**）。"
                    + "**§2.3.4 の `jwt` は、`code` なら `query.jwt`、それ以外は `fragment.jwt`**（`code` は `RT-379.1`）。"
                    + "**§2.1 は、JWT の中の数値（`expires_in`）を JSON の数値で入れることを求める。**"
                    + "**JARM のテストは `code` か、Hybrid のエラーだけを測っていた**（`EX-6.3`・`RT-294.19`）。",
                    "JARM §2.3.1 / JARM §2.3.4 / JARM §2.1 / #487");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("client_name=" + KnownClients.TestClient + " / response_type=code id_token・code token");

                await Flows.EnsureConsentAsync(client, reg);

                r.Step("(1) response_type=code id_token ＋ response_mode=query.jwt");

                AuthZResponse denied = await client.AuthorizeAsync(
                    RequirementTests.JarmHybridParameters(reg, "code id_token", "query.jwt", "state-rt48702-1"));

                string deniedJwt = denied.Get("response");
                string error = denied.Error
                    ?? (string.IsNullOrEmpty(deniedJwt) ? null : Jwt.String(Jwt.Payload(deniedJwt), "error"));

                r.VerifyEqual("invalid_request で断る", "invalid_request", error ?? "（error 無し）");

                r.Verify("クエリで返さない", denied.Where != ParameterLocation.Query,
                    "クエリでない", denied.Where.ToString());

                bool leaked = !string.IsNullOrEmpty(denied.Code) || !string.IsNullOrEmpty(denied.Get("id_token"))
                    || (!string.IsNullOrEmpty(deniedJwt)
                        && (Jwt.Has(Jwt.Payload(deniedJwt), "code") || Jwt.Has(Jwt.Payload(deniedJwt), "id_token")));

                r.Verify("code も id_token も返さない", !leaked, "返さない", leaked ? "**返した**" : "返さない");

                r.Step("(2) response_type=code id_token ＋ response_mode=jwt");

                AuthZResponse hybrid = await client.AuthorizeAsync(
                    RequirementTests.JarmHybridParameters(reg, "code id_token", "jwt", "state-rt48702-2"));

                string hybridJwt = hybrid.Get("response");

                r.Verify("フラグメントに response（JWT）が返る（fragment.jwt）",
                    hybrid.Where == ParameterLocation.Fragment && !string.IsNullOrEmpty(hybridJwt),
                    "Fragment ＋ response", hybrid.ToString());

                Assert.False(string.IsNullOrEmpty(hybridJwt), "前提: response が返ること");

                JsonElement p2 = Jwt.Payload(hybridJwt);

                r.Verify("JWT に code と id_token が入る",
                    Jwt.Has(p2, "code") && Jwt.Has(p2, "id_token"),
                    "両方", (Jwt.Has(p2, "code") ? "code " : "") + (Jwt.Has(p2, "id_token") ? "id_token" : ""));

                r.Step("(3) response_type=code token ＋ response_mode=fragment.jwt");

                AuthZResponse token = await client.AuthorizeAsync(
                    RequirementTests.JarmHybridParameters(reg, "code token", "fragment.jwt", "state-rt48702-3"));

                string tokenJwt = token.Get("response");

                Assert.False(string.IsNullOrEmpty(tokenJwt), "前提: response が返ること（" + token.ToString() + "）");

                JsonElement p3 = Jwt.Payload(tokenJwt);

                r.Verify("JWT に access_token が入る", Jwt.Has(p3, "access_token"),
                    "あり", Jwt.Has(p3, "access_token") ? "あり" : "**無し**");

                //  **未修正の不適合**（Open棟梁 の `ResponseObject.Create` が、応答のパラメタを文字列で入れる。OpenTouryo#797）。
                //    **部品が直ったら、検証に上げる。**
                r.Observe("expires_in の JSON の型（JARM §2.1 は数値。未修正の不適合）", Jwt.KindOf(p3, "expires_in").ToString());

                r.Verify("token_type は JSON の文字列", Jwt.KindOf(p3, "token_type") == JsonValueKind.String,
                    "String", Jwt.KindOf(p3, "token_type").ToString());

                r.Done();
            }
        }

        /// <summary>RT-487.2 の認可要求</summary>
        /// <param name="reg">登録</param>
        /// <param name="responseType">response_type</param>
        /// <param name="responseMode">response_mode</param>
        /// <param name="state">state</param>
        /// <returns>パラメタ</returns>
        private static Dictionary<string, string> JarmHybridParameters(
            ClientRegistration reg, string responseType, string responseMode, string state)
        {
            return new Dictionary<string, string>()
            {
                { "client_id", reg.ClientId },
                { "response_type", responseType },
                //  **トークンを含む応答は、トークン用の redirect_uri へ返す**（HybridFlowTests と同じ）。
                { "redirect_uri", reg.RedirectUriToken },
                { "scope", "openid" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "prompt", "none" },
                { "response_mode", responseMode }
            };
        }

        #endregion

        #region RT-487.5

        /// <summary>RFC 7636 附録 B の例（code_verifier）</summary>
        private const string PkceVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>RT-487.5 code_challenge の無い認可の code に code_verifier を送ると断る（PKCE のダウングレード）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48705_code_challengeの無い認可のcodeにcode_verifierを送ると断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-487.5",
                    "code_challenge を送らなかった認可の code に、トークン要求で code_verifier を送ると、invalid_grant で断る（秘密を持つクライアントも、秘密を持たないクライアントも）",
                    "**RFC 9700 §4.8.2 は、認可要求に code_challenge が無かったなら、code_verifier を含むトークン要求を断ることを求める**（PKCE のダウングレードを防ぐ）。"
                    + "**逆向き（code_challenge を送ったのに code_verifier が無い）は `RT-245.3` が測る。**"
                    + "(3) の対照（code_verifier を送らなければ引き換えられる）が無いと、code_challenge の無い code がそもそも引き換えられない状態と区別できない。",
                    "RFC 9700 §4.8.2 / RFC 9700 §2.1.1 / RFC 7636 §4.6 / #487");

                ClientRegistration confidential = Flows.Registration(client, KnownClients.TestClient);
                ClientRegistration pub = Flows.Registration(client, KnownClients.DeviceClient);

                r.Target("POST /token（秘密を持つ " + KnownClients.TestClient + " は client_secret、秘密を持たない "
                    + KnownClients.DeviceClient + " は client_id と code_verifier）");

                r.Step("(1) 秘密を持つクライアントが、code_challenge を送らずに取った code を、client_secret と code_verifier で引き換える");

                AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                    client, confidential, redirectUri: confidential.RedirectUri, state: "state-rt4875a");

                Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが返ること（" + authz.ToString() + "）");

                JsonResponse withVerifier = await Flows.ExchangeCodeAsync(
                    client, confidential, authz.Code, redirectUri: confidential.RedirectUri,
                    extra: new Dictionary<string, string>()
                    {
                        { "code_verifier", RequirementTests.PkceVerifier }
                    });

                r.Verify("トークンを発行しない", string.IsNullOrEmpty(withVerifier.AccessToken),
                    "発行しない", string.IsNullOrEmpty(withVerifier.AccessToken) ? "発行しない" : "**発行した**");

                r.VerifyEqual("エラーは invalid_grant", "invalid_grant", withVerifier.Error ?? "（無し）");

                r.Step("(2) 秘密を持たないクライアントが、code_challenge を送らずに取った code を、client_id と code_verifier で引き換える");

                AuthZResponse publicAuthZ = await Flows.AuthorizeCodeAsync(
                    client, pub, redirectUri: pub.RedirectUri, state: "state-rt4875b");

                Assert.False(string.IsNullOrEmpty(publicAuthZ.Code), "前提: 認可コードが返ること（" + publicAuthZ.ToString() + "）");

                JsonResponse publicWithVerifier = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "authorization_code" },
                    { "code", publicAuthZ.Code },
                    { "client_id", pub.ClientId },
                    { "redirect_uri", pub.RedirectUri },
                    { "code_verifier", RequirementTests.PkceVerifier }
                });

                r.Verify("トークンを発行しない", string.IsNullOrEmpty(publicWithVerifier.AccessToken),
                    "発行しない", string.IsNullOrEmpty(publicWithVerifier.AccessToken) ? "発行しない" : "**発行した**");

                r.VerifyEqual("エラーは invalid_grant", "invalid_grant", publicWithVerifier.Error ?? "（無し）");

                r.Step("(3)（対照）秘密を持つクライアントが、code_challenge を送らずに取った code を、code_verifier を送らずに引き換えると、トークンが返る");

                AuthZResponse again = await Flows.AuthorizeCodeAsync(
                    client, confidential, redirectUri: confidential.RedirectUri, state: "state-rt4875c");

                Assert.False(string.IsNullOrEmpty(again.Code), "前提: 2 回目の認可コードが返ること（" + again.ToString() + "）");

                JsonResponse ok = await Flows.ExchangeCodeAsync(
                    client, confidential, again.Code, redirectUri: confidential.RedirectUri);

                r.Verify("トークンが返る", !string.IsNullOrEmpty(ok.AccessToken),
                    "返る", string.IsNullOrEmpty(ok.AccessToken) ? "**返らない**（" + ok.ToString() + "）" : "返った");

                r.Done();
            }
        }

        #endregion

        #region RT-487.6

        /// <summary>RT-487.6 refresh_token の更新で、元の認可に無い scope を足せない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48706_refresh_tokenの更新で元の認可に無いscopeを足せない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-487.6",
                    "refresh_token の更新の要求に、元の認可に無い scope（profile・phone・address）を足しても、更新で出す access_token の scope は元の範囲のまま",
                    "**RFC 9700 §4.14.2 は、refresh_token を、利用者が同意した scope に縛ることを求める**（RFC 6749 §6 も、元の認可に無い scope を求めることを禁じる）。"
                    + "**MPAS は、元の範囲の外を求める更新を `invalid_scope` で断る**（RFC 6749 §5.2。#632。**以前は更新の要求の scope を受けずに、元の範囲で出し直していた**）。"
                    + "**範囲を広げないことを、更新で出した access_token の `scopes` で確かめる**（`EX-1.1` は scope を省いた更新だけを測る）。",
                    "RFC 9700 §4.14.2 / RFC 6749 §6 / #487");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("client_name=" + KnownClients.MvcSample + " / 元の scope=openid email / 更新の scope=openid email profile phone address");

                r.Step("(1) 認可コード フローで、scope=openid email の access_token と refresh_token を得る");

                JsonResponse first = await Flows.RunAuthorizationCodeFlowAsync(
                    client, KnownClients.MvcSample, "openid email");

                Assert.False(string.IsNullOrEmpty(first.RefreshToken),
                    "前提: refresh_token が発行されること");

                List<string> before = Jwt.Scopes(Jwt.Payload(first.AccessToken));
                before.Sort(StringComparer.Ordinal);

                r.Step("(2) 元の認可に無い scope を足して、refresh_token で更新する");

                JsonResponse second = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "refresh_token" },
                    { "refresh_token", first.RefreshToken },
                    { "scope", "openid email profile phone address" },
                    { "client_id", reg.ClientId },
                    { "client_secret", reg.ClientSecret }
                });

                //  **断るか、元の範囲で出すかは、RFC 6749 §6 が決めていない**（どちらでも広がらない）。断ったなら、範囲の確かめは要らない。
                r.Observe("更新の応答", string.IsNullOrEmpty(second.AccessToken)
                    ? "断った（error=" + (second.Error ?? "（無し）") + "）" : "出した");

                //  **#632 で、更新の要求の scope を読み、元の範囲の外は invalid_scope で断るようにした**（RFC 6749 §5.2）。
                //    **以前は元の範囲で出し直していた**ので、下の範囲の確かめを通っていた。断るようになると下を通らないので、断ることをここで確かめる。
                r.VerifyEqual("断る（invalid_scope。#632）", "invalid_scope", second.Error ?? "（無い）");

                if (!string.IsNullOrEmpty(second.AccessToken))
                {
                    List<string> after = Jwt.Scopes(Jwt.Payload(second.AccessToken));
                    after.Sort(StringComparer.Ordinal);

                    r.VerifyEqual("元と同じ範囲である（scopes）",
                        string.Join(" ", before), string.Join(" ", after));

                    foreach (string added in new[] { "profile", "phone", "address" })
                    {
                        r.Verify("足した " + added + " が入らない", !after.Contains(added),
                            "入らない", after.Contains(added) ? "**入った**" : "入らない");
                    }
                }

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>クレームの値を、型によらず文字列にする（無ければ null）</summary>
        private static string Raw(JsonElement claims, string name)
        {
            return claims.TryGetProperty(name, out JsonElement v) ? v.GetRawText() : null;
        }

        /// <summary>空・null を（無し）と見せる</summary>
        private static string Shown(string value)
        {
            return string.IsNullOrEmpty(value) ? "（無し）" : value;
        }

        #endregion
    }
    /// <summary>
    /// RT-469 のうち、CIBA の認証デバイスを使うもの（`CibaTests.DeviceCollection` で順に流す）。
    /// </summary>
    [Collection(CibaTests.DeviceCollection)]
    public class RequirementCibaTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public RequirementCibaTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-469.6 CIBA の認証要求の知らないパラメタは無視する</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46906_CIBAの知らないパラメタは無視する(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-469.6",
                    "CIBA の認証要求に**知らないパラメタ**（フォームと、署名した `request` の中）を足しても、受け付ける",
                    "**OP は、認証要求の知らないパラメタを無視する**（CIBA Core 1.0 §7.2 の MUST）。"
                    + "**断ると、拡張のパラメタを送るクライアントが繋がらない。**",
                    "CIBA Core 1.0 §7.2 / #469");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("client_name=" + KnownClients.FapiCibaClient + " / login_hint=" + TestEnv.TestUserName(targetKey));

                r.Step("(1) 利用者 : 認証デバイスを登録する");

                await CibaTests.RegisterDeviceAsync(r, client);

                r.Step("(2) クライアント : 知らないパラメタ（x_e2e_unknown）を、request の中とフォームの両方に足して POST /ciba_authz");

                string request = await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId, new Dictionary<string, object>()
                {
                    { "login_hint", TestEnv.TestUserName(targetKey) },
                    { "binding_message", "E2E-469" },
                    { "x_e2e_unknown", "rt469" }
                });

                JsonResponse start = await client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
                {
                    { "request", request },
                    { "x_e2e_unknown", "rt469" }
                }, reg.ClientId);

                r.VerifyEqual("HTTP 200", "200", ((int)start.StatusCode).ToString());

                r.Verify("auth_req_id が返る", !string.IsNullOrEmpty(start.String("auth_req_id")),
                    "返る", string.IsNullOrEmpty(start.String("auth_req_id")) ? "**返らない**（" + start.ToString() + "）" : "返った（値は伏せる）");

                r.Done();
            }
        }
    }
}
