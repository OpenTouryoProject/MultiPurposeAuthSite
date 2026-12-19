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
//* クラス名        ：AccessTokenClaimsTests
//* クラス日本語名  ：RT-584 アクセス トークンと照会の応答の client_id・scope（RFC 9068・RFC 7662）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#584）
//*  2026/12/20  玄人 幸道         RT-584.1・.2 を、独自の scopes が無いことを確かめる形にした（#589）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-584. アクセス トークンに `client_id`・`scope` のクレームを入れ、照会の応答にも `scope`・`client_id` を返す（#584）。
    /// </summary>
    /// <remarks>
    /// **以前は、アクセス トークンに `client_id`（RFC 9068 §2.2 の REQUIRED）が無く、範囲は独自の `scopes`（配列）だけだった。**
    /// **照会（`/introspect`）の応答も、範囲を `scopes` で返し、`client_id` を返していなかった**（RFC 7662 §2.2 の `scope`・`client_id`）。
    /// **`scopes` は残す**（本サイトの資源の口・利用者の Web API が読んでいる）。**id_token には `client_id`・`scope` を写さない。**
    /// </remarks>
    public class AccessTokenClaimsTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AccessTokenClaimsTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-584.1 アクセス トークン（認可コード・更新・client_credentials・Implicit）に client_id と scope が入り、id_token には入らない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT58401_アクセストークンにclient_idとscopeが入る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-584.1",
                    "アクセス トークン（認可コード・更新・client_credentials・Implicit）に、client_id（要求したクライアント）と scope（空白区切りの文字列）が入り、独自の scopes は入らない。id_token には client_id・scope が入らない",
                    "**RFC 9068 §2.2 は client_id を REQUIRED、§2.2.3 は要求に scope があれば scope（空白区切り。RFC 8693 §4.2）を SHOULD とする。**"
                    + "**以前は client_id が無く、範囲は独自の scopes（配列）だけだった**ので、RFC 9068 に沿った資源サーバはクライアントを特定できなかった。"
                    + "**#589 で独自の scopes を消し、範囲は scope だけで持つ。**"
                    + "**トークンを作る経路は 2 つ**（クレームから作る：Implicit・client_credentials、預けた payload から作る：認可コード・更新）なので、両方で測る。",
                    "RFC 9068 §2.2 / RFC 9068 §2.2.3 / #584 / #589");

                ClientRegistration code = Flows.Registration(client, KnownClients.MvcSample);
                ClientRegistration implicitReg = Flows.Registration(client, KnownClients.TestClient);
                ClientRegistration m2m = Flows.InjectedRegistration(client, KnownClients.TestClient_36);

                r.Target("client_name=" + KnownClients.MvcSample + "（認可コード・更新）/ " + KnownClients.TestClient + "（Implicit）/ " + KnownClients.TestClient_36 + "（client_credentials）");

                r.Step("(1) 認可コード フローでトークンを取る（scope=openid email）");
                JsonResponse first = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample, "openid email");
                Assert.False(string.IsNullOrEmpty(first.AccessToken), "前提: 認可コードでトークンを取れること（error=" + first.Error + "）");
                AccessTokenClaimsTests.VerifyClaims(r, "認可コード", first.AccessToken, code.ClientId);

                r.Step("(2) refresh_token で更新する");
                JsonResponse second = await Flows.RefreshAsync(client, code, first.RefreshToken);
                Assert.False(string.IsNullOrEmpty(second.AccessToken), "前提: 更新できること（error=" + second.Error + "）");
                AccessTokenClaimsTests.VerifyClaims(r, "更新", second.AccessToken, code.ClientId);

                r.Step("(3) client_credentials でトークンを取る（scope=profile）");
                JsonResponse cc = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "client_credentials" },
                    { "scope", "profile" },
                    { "client_id", m2m.ClientId },
                    { "client_secret", m2m.ClientSecret }
                });
                Assert.False(string.IsNullOrEmpty(cc.AccessToken), "前提: client_credentials でトークンを取れること（error=" + cc.Error + "）");
                AccessTokenClaimsTests.VerifyClaims(r, "client_credentials", cc.AccessToken, m2m.ClientId);

                r.Step("(4) Implicit（response_type=id_token token、scope=openid email）でトークンを取る");
                AuthZResponse res = await client.AuthorizeAsync(new Dictionary<string, string>()
                {
                    { "response_type", "id_token token" },
                    { "client_id", implicitReg.ClientId },
                    { "scope", "openid email" },
                    { "redirect_uri", implicitReg.RedirectUriToken },
                    { "state", "state-" + Guid.NewGuid().ToString("N") },
                    { "nonce", "nonce-" + Guid.NewGuid().ToString("N") }
                });
                if (res.NeedsConsent)
                {
                    res = await client.GrantConsentAsync(res);
                }

                string accessToken = res.Get("access_token");
                string idToken = res.Get("id_token");
                Assert.False(string.IsNullOrEmpty(accessToken) || string.IsNullOrEmpty(idToken),
                    "前提: access_token と id_token が返ること（" + res.ToString() + "）");
                AccessTokenClaimsTests.VerifyClaims(r, "Implicit", accessToken, implicitReg.ClientId);

                JsonElement idPayload = Jwt.Payload(idToken);
                r.Verify("id_token には client_id・scope・scopes が入らない（id_token は変えない）",
                    !Jwt.Has(idPayload, "client_id") && !Jwt.Has(idPayload, "scope") && !Jwt.Has(idPayload, "scopes"),
                    "どれも項目なし",
                    "client_id = " + (Jwt.Has(idPayload, "client_id") ? "**あり**" : "なし")
                    + " / scope = " + (Jwt.Has(idPayload, "scope") ? "**あり**" : "なし")
                    + " / scopes = " + (Jwt.Has(idPayload, "scopes") ? "**あり**" : "なし"));

                r.Done();
            }
        }

        /// <summary>RT-584.2 照会の応答に scope（空白区切りの文字列）と client_id が返る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT58402_照会の応答にscopeとclient_idが返る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-584.2",
                    "照会（/introspect）の応答に、scope（空白区切りの文字列）と client_id（トークンを出したクライアント）が返り、独自の scopes は返らない",
                    "**RFC 7662 §2.2 は、範囲を scope（RFC 6749 §3.3 の空白区切り）、トークンを要求したクライアントを client_id で返すとする（どちらも OPTIONAL）。**"
                    + "**以前は範囲を独自の scopes で返し、client_id を返していなかった**ので、RFC 7662 に沿った資源サーバは範囲もクライアントも読めなかった。"
                    + "**#589 で独自の scopes を消した。**",
                    "RFC 7662 §2.2 / #584 / #589");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("client_name=" + KnownClients.MvcSample + " / POST /introspect");
                r.Step("(1) 認可コード フローで access_token を得る（scope=openid email）");
                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample, "openid email");
                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: トークンを取れること（error=" + token.Error + "）");

                r.Step("(2) 発行先の資格情報で、POST /introspect に token と token_type_hint=access_token を送る");
                JsonResponse res = await Flows.IntrospectAsync(client, reg, token.AccessToken, "access_token");
                Assert.True(res.KindOf("active") == JsonValueKind.True, "前提: active=true であること（" + res.ToString() + "）");

                string expectedScope = Jwt.String(Jwt.Payload(token.AccessToken), "scope");
                Assert.False(string.IsNullOrEmpty(expectedScope), "前提: アクセス トークンに scope が在ること");

                r.Verify("**scope が空白区切りの文字列で返る**",
                    res.KindOf("scope") == JsonValueKind.String,
                    "文字列", res.KindOf("scope") == JsonValueKind.Undefined ? "**項目なし**" : "型 = " + res.KindOf("scope"));
                r.VerifyEqual("scope の値は、トークンの scope と同じ", expectedScope, res.String("scope") ?? "（返らない）");
                r.VerifyEqual("**client_id は、トークンを出したクライアント**", reg.ClientId, res.String("client_id") ?? "（返らない）");
                r.Verify("**独自の scopes は返らない**（#589）", res.KindOf("scopes") == JsonValueKind.Undefined,
                    "項目なし", res.KindOf("scopes") == JsonValueKind.Undefined ? "項目なし" : "**あり**");

                r.Done();
            }
        }

        /// <summary>アクセス トークンの client_id・scope を確かめ、独自の scopes が無いことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">経路の名前</param>
        /// <param name="accessToken">アクセス トークン</param>
        /// <param name="clientId">要求したクライアント</param>
        private static void VerifyClaims(TestReport r, string label, string accessToken, string clientId)
        {
            JsonElement payload = Jwt.Payload(accessToken);
            List<string> scopes = Jwt.Scopes(payload);

            r.VerifyEqual("[" + label + "] **client_id は、要求したクライアント**（RFC 9068 §2.2）",
                clientId, Jwt.String(payload, "client_id") ?? "（項目なし）");
            r.Verify("[" + label + "] **scope は文字列**（RFC 9068 §2.2.3）",
                Jwt.KindOf(payload, "scope") == JsonValueKind.String,
                "文字列", Jwt.KindOf(payload, "scope") == JsonValueKind.Undefined ? "**項目なし**" : "型 = " + Jwt.KindOf(payload, "scope"));
            r.Verify("[" + label + "] scope は空でない",
                scopes.Count > 0, "1 つ以上", "数 = " + scopes.Count);
            r.Verify("[" + label + "] **独自の scopes は入らない**（#589）",
                !Jwt.Has(payload, "scopes"), "項目なし", Jwt.Has(payload, "scopes") ? "**あり**（型 = " + Jwt.KindOf(payload, "scopes") + "）" : "項目なし");
        }
    }
}
