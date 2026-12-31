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
//* クラス名        ：RefreshTokenScopeTests
//* クラス日本語名  ：RT-632 refresh_token での更新で、要求の scope を読む（RFC 6749 §6）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/30  玄人 幸道         新規（#632）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-632. **refresh_token での更新（`grant_type=refresh_token`）で、要求の `scope` を読む**（RFC 6749 §6）。
    /// </summary>
    /// <remarks>
    /// **以前は要求の `scope` を読まず、送られても元の範囲（#627 の後は、今の登録で絞った範囲）のままアクセス トークンを作っていた。**
    /// **狭めるのは作るアクセス トークンだけで、入れ替えて出す新しい refresh_token には元の範囲を預ける**（RFC 6749 §6 の MUST）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-632.1`** | **元の範囲の中に狭めると、アクセス トークンと応答の `scope` がその範囲になり、新しい refresh_token は元の範囲を持つ** |
    /// | **`RT-632.2`** | **元の範囲の外（大文字小文字だけ違うものを含む）を求めると `invalid_scope` で、その refresh_token は消費されない** |
    /// | **`RT-632.3`** | **入れ替えない登録（fapi2）でも狭められ、同じ refresh_token は元の範囲を持ち続ける** |
    ///
    /// **今の登録の範囲（#627）との組み合わせ**は、登録を書き換えられる動的登録の部品が在る `ClientRegistrationTests` の `RT-632.4` が測る。
    /// </remarks>
    public class RefreshTokenScopeTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public RefreshTokenScopeTests(ITestOutputHelper output) : base(output)
        {
        }

        #region 補助

        /// <summary>client_secret の登録で、要求の scope を付けて更新する</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="refreshToken">refresh_token</param>
        /// <param name="scope">要求の scope（null なら送らない）</param>
        /// <returns>応答</returns>
        private static Task<JsonResponse> RefreshAsync(
            IdPClient client, ClientRegistration reg, string refreshToken, string scope)
        {
            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "grant_type", "refresh_token" },
                { "refresh_token", refreshToken },
                { "client_id", reg.ClientId },
                { "client_secret", reg.ClientSecret }
            };

            if (scope != null)
            {
                form["scope"] = scope;
            }

            return client.TokenAsync(form);
        }

        /// <summary>アクセス トークンの scope（空白でつなぐ）</summary>
        /// <param name="res">トークンの応答</param>
        /// <returns>scope</returns>
        private static string ScopeOf(JsonResponse res)
        {
            return string.Join(" ", Jwt.Scopes(Jwt.Payload(res.AccessToken ?? "")));
        }

        #endregion

        #region RT-632.1

        /// <summary>RT-632.1 元の範囲の中に狭めて更新すると、アクセス トークンだけが狭まる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63201_更新の要求のscopeでアクセストークンを狭める(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-632.1",
                    "**`openid email` の refresh_token を `scope=email` で更新すると、アクセス トークンと応答の `scope` が `email` になり、新しい refresh_token を `scope` なしで更新すると `openid email` に戻る**",
                    "**更新の要求の `scope` は、元の範囲の中で、作るアクセス トークンの範囲を狭める**（RFC 6749 §6）。"
                    + "**新しい refresh_token の範囲は、要求の refresh_token の範囲と同じ**（RFC 6749 §6 の MUST）。"
                    + "**作った範囲が要求と違えば、応答の `scope` は必須**（RFC 6749 §5.1）。**以前は要求の `scope` を読まず、`openid email` のまま作っていた**",
                    "RFC 6749 §6 / RFC 6749 §5.1 / #632");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("POST /token（grant_type=refresh_token。scope=email。client_name=" + KnownClients.TestClient + "。client_secret）");

                r.Step("(1) 認可コード フローで、openid email の refresh_token を得る");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(
                    client, KnownClients.TestClient, "openid email", "nonce-rt6321");

                Assert.False(string.IsNullOrEmpty(token.RefreshToken),
                    "前提: refresh_token が返ること（" + token.ToString() + "）");

                r.Step("(2) scope=email を付けて更新する");

                JsonResponse narrowed = await RefreshTokenScopeTests.RefreshAsync(client, reg, token.RefreshToken, "email");

                r.VerifyEqual("HTTP 200", "200", ((int)narrowed.StatusCode).ToString());
                r.VerifyEqual("アクセス トークンの scope は email だけ", "email", RefreshTokenScopeTests.ScopeOf(narrowed));
                r.VerifyEqual("応答の scope は email", "email", narrowed.String("scope") ?? "（無い）");
                r.Observe("id_token を返したか（openid を外した）", string.IsNullOrEmpty(narrowed.IdToken) ? "返さない" : "返した");

                string rotated = narrowed.RefreshToken;

                Assert.False(string.IsNullOrEmpty(rotated), "前提: 入れ替えた refresh_token が返ること");

                r.Step("(3) (2) の新しい refresh_token を、scope を付けずに更新する");

                JsonResponse again = await RefreshTokenScopeTests.RefreshAsync(client, reg, rotated, null);

                r.VerifyEqual("HTTP 200", "200", ((int)again.StatusCode).ToString());
                r.VerifyEqual("新しい refresh_token は元の範囲を持つので、openid email に戻る", "openid email",
                    RefreshTokenScopeTests.ScopeOf(again));

                r.Done();
            }
        }

        #endregion

        #region RT-632.2

        /// <summary>RT-632.2 元の範囲の外を求めると invalid_scope で、refresh_token は消費されない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63202_元の範囲の外のscopeはinvalid_scopeで消費しない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-632.2",
                    "**`openid email` の refresh_token を `scope=openid profile`（profile は元の範囲の外）・`scope=EMAIL`（大文字小文字だけ違う）で更新すると `400` ＋ `invalid_scope` で、同じ refresh_token を `scope` なしで更新すると通る**",
                    "**求める範囲は、元の範囲に無いものを含んではならない**（RFC 6749 §6 の MUST NOT）。**含めば `invalid_scope`**（RFC 6749 §5.2）。"
                    + "**scope の値は大文字小文字を区別する**（RFC 6749 §3.3）。"
                    + "**断るのは消費する前**（要求を直して、同じ refresh_token でやり直せる。消費の後で断ると、入れ替える登録では refresh_token を失う）",
                    "RFC 6749 §6 / RFC 6749 §5.2 / RFC 6749 §3.3 / #632");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("POST /token（grant_type=refresh_token。元の範囲の外の scope。client_name=" + KnownClients.TestClient + "。client_secret）");

                r.Step("(1) 認可コード フローで、openid email の refresh_token を得る");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(
                    client, KnownClients.TestClient, "openid email", "nonce-rt6322");

                string refreshToken = token.RefreshToken;

                Assert.False(string.IsNullOrEmpty(refreshToken),
                    "前提: refresh_token が返ること（" + token.ToString() + "）");

                (string Step, string Scope, string What)[] cases = new (string, string, string)[]
                {
                    ("(2)", "openid profile", "元の範囲の外（profile）を含む"),
                    ("(3)", "EMAIL", "大文字小文字だけ違う（EMAIL）"),
                };

                foreach ((string step, string scope, string what) in cases)
                {
                    r.Step(step + " scope=" + scope + "（" + what + "）を付けて更新する");

                    JsonResponse refused = await RefreshTokenScopeTests.RefreshAsync(client, reg, refreshToken, scope);

                    r.VerifyEqual(step + " HTTP 400", "400", ((int)refused.StatusCode).ToString());
                    r.VerifyEqual(step + " invalid_scope", "invalid_scope", refused.Error ?? "（無い）");
                    r.Verify(step + " アクセス トークンを出さない", string.IsNullOrEmpty(refused.AccessToken),
                        "出さない", string.IsNullOrEmpty(refused.AccessToken) ? "出さない" : "**出した**");
                }

                r.Step("(4) 同じ refresh_token を、scope を付けずに更新する");

                JsonResponse after = await RefreshTokenScopeTests.RefreshAsync(client, reg, refreshToken, null);

                r.VerifyEqual("HTTP 200（断った更新で消費していない）", "200", ((int)after.StatusCode).ToString());
                r.VerifyEqual("アクセス トークンの scope は元の範囲", "openid email", RefreshTokenScopeTests.ScopeOf(after));

                //  **空白だけの scope**（RFC 6749 §3.3 の scope-token は 1 文字以上なので、形の崩れとも読める）は、**無いものとして扱う**（仕様の幅。観測。#632 の別モデルのレビュー）。
                r.Step("(5) (4) の新しい refresh_token を、空白だけの scope を付けて更新する");

                Assert.False(string.IsNullOrEmpty(after.RefreshToken), "前提: 入れ替えた refresh_token が返ること");

                JsonResponse blank = await RefreshTokenScopeTests.RefreshAsync(client, reg, after.RefreshToken, " ");

                r.Observe("空白だけの scope の更新の結果",
                    "HTTP " + (int)blank.StatusCode + " / " + (blank.Error ?? ("scope=" + RefreshTokenScopeTests.ScopeOf(blank))),
                    "空白だけの値は、scope が無いものとして元の範囲で通す（invalid_scope にしない）");

                r.Done();
            }
        }

        #endregion

        #region RT-632.3

        /// <summary>RT-632.3 入れ替えない登録（fapi2）でも、更新の要求の scope で狭められる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63203_fapi2の登録でも更新の要求のscopeで狭める(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-632.3",
                    "**fapi2 の登録（refresh_token を入れ替えない）で、`openid email` の refresh_token を `scope=email` で更新すると、アクセス トークンが `email` になり、同じ refresh_token を `scope` なしで更新すると `openid email` に戻る**",
                    "**入れ替えない登録では、同じ refresh_token を使い続ける**（FAPI 2.0 Security Profile §5.3.2.1。#367）。"
                    + "**更新の要求の `scope` で狭めても、refresh_token の範囲は変わらない**（RFC 6749 §6）",
                    "RFC 6749 §6 / FAPI 2.0 Security Profile §5.3.2.1 / #632");

                r.Target("POST /token（grant_type=refresh_token。scope=email。client_name=" + KnownClients.TestClient_32 + "。fapi2。private_key_jwt）");

                r.Step("(1) PAR・PKCE（S256）・DPoP の証明を添えて、openid email の refresh_token を得る");

                (ClientRegistration reg, string issuer, string tokenEndpoint, string refreshToken) =
                    await RefreshTokenRotationTests.Fapi2RefreshTokenAsync(client);

                r.Step("(2) scope=email を付けて更新する");

                JsonResponse narrowed = await RefreshTokenRotationTests.Fapi2RefreshAsync(
                    client, reg, issuer, tokenEndpoint, refreshToken, es256: true, scope: "email");

                r.VerifyEqual("HTTP 200", "200", ((int)narrowed.StatusCode).ToString());
                r.VerifyEqual("アクセス トークンの scope は email だけ", "email", RefreshTokenScopeTests.ScopeOf(narrowed));
                r.Verify("新しい refresh_token を返さない（入れ替えない）", string.IsNullOrEmpty(narrowed.RefreshToken),
                    "返さない", string.IsNullOrEmpty(narrowed.RefreshToken) ? "返さなかった" : "**返した**");

                r.Step("(3) 同じ refresh_token を、scope を付けずに更新する");

                JsonResponse again = await RefreshTokenRotationTests.Fapi2RefreshAsync(
                    client, reg, issuer, tokenEndpoint, refreshToken, es256: true);

                r.VerifyEqual("HTTP 200", "200", ((int)again.StatusCode).ToString());
                r.VerifyEqual("refresh_token の範囲は変わらないので、openid email に戻る", "openid email",
                    RefreshTokenScopeTests.ScopeOf(again));

                r.Done();
            }
        }

        #endregion
    }
}
