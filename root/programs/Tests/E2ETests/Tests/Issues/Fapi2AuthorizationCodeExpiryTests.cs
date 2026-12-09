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
//* クラス名        ：Fapi2AuthorizationCodeExpiryTests
//* クラス日本語名  ：RT-471 fapi2 の登録に出す認可コードは、60 秒で切れる（FAPI 2.0 Security Profile §5.3.2.1 の 11）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規（#471）
//*  2026/12/09  玄人 幸道         fapi2 の認可コードを、PAR に預けてから取る（fapi2 は PAR が必須になった。#497）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-471. **fapi2 の登録に認可エンドポイントで出す認可コードは、設定の寿命（既定 600 秒）によらず、60 秒で切れる**。
    /// </summary>
    /// <remarks>
    /// **FAPI 2.0 Security Profile §5.3.2.1 の 11**：「shall issue authorization codes with a maximum lifetime of 60 seconds」。
    /// **以前は、設定 `OAuth2AuthorizationCodeExpireTimeSpanFromSeconds` の 1 つで、登録種別によらず 600 秒だった。**
    ///
    /// - **既定の寿命のまま測る**（`-ShortLifetimes` の構成ではない。**クラス名に `LifetimeTests` を含めない**：既定の通しが外す）
    /// - **1 回だけ 60 秒を超えて待ち、fapi2 と normal のコードを両方測る**（normal のコードは切れない＝寿命を全体で縮めていない）。
    ///   **同じ待ちで、引き換えたコードを 60 秒の後に再び送り、1 回目のトークンが失効することも測る**（RFC 6749 §4.1.2・#421）
    /// - **待たずに同じ形の要求を送って引き換えられることを、対照として測る**（期限と関係の無い理由で断られていないことを示す）
    /// - クライアントは `TestClient_32`（fapi2・`private_key_jwt`）と `MvcSample`（normal）
    /// </remarks>
    public class Fapi2AuthorizationCodeExpiryTests : TargetTestBase
    {
        /// <summary>client_assertion_type（RFC 7523 §2.2）</summary>
        private const string JwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

        /// <summary>code_verifier（RFC 7636 Appendix B）</summary>
        private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>Verifier の S256（RFC 7636 Appendix B）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>待つ時間（60 秒と、期限を秒に丸める分を超える）</summary>
        private static readonly TimeSpan Wait = TimeSpan.FromSeconds(62);

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public Fapi2AuthorizationCodeExpiryTests(ITestOutputHelper output) : base(output) { }

        #region RT-471.1

        /// <summary>RT-471.1 fapi2 の認可コードは 60 秒で切れ、normal の認可コードは切れない。切れた後の再利用でも、1 回目のトークンを失効させる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47101_fapi2の認可コードは60秒で切れる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-471.1",
                    "**fapi2 の登録の認可コードは、60 秒を過ぎたら `invalid_grant` で断る（同じ形の要求を、待たずに送れば引き換えられる）。normal の登録の認可コードは、同じ時間の後も引き換えられる。"
                    + "引き換えたコードを 60 秒の後に再び送っても、1 回目に出したトークンを失効させる**",
                    "**FAPI 2.0 は、認可コードの寿命を最大 60 秒にすることを求める**（§5.3.2.1 の 11）。"
                    + "**以前は、設定の 1 つの寿命（既定 600 秒）で、登録種別によらず同じだった。**"
                    + "**normal の登録は、設定の寿命のまま**（寿命を全体で縮めていない）。"
                    + "**コードの再利用は、寿命を過ぎていても失効させる**（RFC 6749 §4.1.2。寿命で先に断ると、再利用に気付ける時間が 60 秒に縮む。#421 の後退を防ぐ）。",
                    "FAPI 2.0 Security Profile §5.3.2.1 / RFC 6749 §4.1.2 / #471");

                ClientRegistration fapi2 = Flows.InjectedRegistration(client, KnownClients.TestClient_32);
                ClientRegistration normal = Flows.Registration(client, KnownClients.MvcSample);
                string issuer = await client.IssuerAsync();

                r.Target("POST /token（grant_type=authorization_code。client_name=" + KnownClients.TestClient_32
                    + "（fapi2）と " + KnownClients.MvcSample + "（normal））");

                r.Step("(1) fapi2 の認可コードを得て、待たずに引き換える（対照。同じ形の要求が通ること）");

                string usedCode = await Fapi2AuthorizationCodeExpiryTests.AuthorizeFapi2Async(client, fapi2);

                JsonResponse first = await client.TokenWithDPoPAsync(
                    Fapi2AuthorizationCodeExpiryTests.CodeForm(client, fapi2, issuer, usedCode));

                r.VerifyEqual("待たずに引き換えれば HTTP 200", "200", ((int)first.StatusCode).ToString());
                Assert.False(string.IsNullOrEmpty(first.RefreshToken),
                    "前提: refresh_token が返ること（" + first.ToString() + "）");

                r.Step("(2) fapi2 と normal の認可コードを、もう 1 つずつ得る（引き換えない）");

                string fapi2Code = await Fapi2AuthorizationCodeExpiryTests.AuthorizeFapi2Async(client, fapi2);

                AuthZResponse authzNormal = await Flows.AuthorizeCodeAsync(
                    client, normal, "openid", "state-rt4711", "nonce-rt4711", normal.RedirectUri);

                Assert.False(string.IsNullOrEmpty(authzNormal.Code),
                    "前提: normal の認可コードが取得できること（" + authzNormal.ToString() + "）");

                r.Step("(3) " + Fapi2AuthorizationCodeExpiryTests.Wait.TotalSeconds + " 秒待つ");

                await Task.Delay(Fapi2AuthorizationCodeExpiryTests.Wait);

                r.Step("(4) fapi2 の認可コードを、(1) と同じ形で引き換える");

                JsonResponse expired = await client.TokenWithDPoPAsync(
                    Fapi2AuthorizationCodeExpiryTests.CodeForm(client, fapi2, issuer, fapi2Code));

                r.VerifyEqual("HTTP 400 ＋ invalid_grant（期限切れ）", "400 invalid_grant",
                    ((int)expired.StatusCode).ToString() + " " + (expired.Error ?? "（無し）"));
                r.Verify("トークンを出さない", string.IsNullOrEmpty(expired.AccessToken),
                    "出さない", string.IsNullOrEmpty(expired.AccessToken) ? "出さない" : "**出した**");

                r.Step("(5) normal の認可コードを引き換える");

                JsonResponse alive = await Flows.ExchangeCodeAsync(client, normal, authzNormal.Code, normal.RedirectUri);

                r.VerifyEqual("HTTP 200（normal は設定の寿命のまま）", "200", ((int)alive.StatusCode).ToString());
                r.Verify("access_token を出す", !string.IsNullOrEmpty(alive.AccessToken),
                    "出す", string.IsNullOrEmpty(alive.AccessToken) ? "**出さない**" : "出す");

                r.Step("(6) (1) で引き換えた fapi2 の認可コードを、もう一度送る");

                JsonResponse reused = await client.TokenWithDPoPAsync(
                    Fapi2AuthorizationCodeExpiryTests.CodeForm(client, fapi2, issuer, usedCode));

                r.VerifyEqual("HTTP 400 ＋ invalid_grant", "400 invalid_grant",
                    ((int)reused.StatusCode).ToString() + " " + (reused.Error ?? "（無し）"));

                r.Step("(7) (1) の refresh_token で更新する");

                JsonResponse refreshed = await client.TokenWithDPoPAsync(
                    Fapi2AuthorizationCodeExpiryTests.RefreshForm(client, fapi2, issuer, first.RefreshToken));

                r.VerifyEqual("HTTP 400 ＋ invalid_grant（再利用で失効した）", "400 invalid_grant",
                    ((int)refreshed.StatusCode).ToString() + " " + (refreshed.Error ?? "（無し）"));

                r.Done();
            }
        }

        #endregion
        #region 部品

        /// <summary>PS256 の client_assertion を作る（fapi2 の aud は issuer。FAPI の登録は RS256 を断る。#323・#395）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="issuer">issuer</param>
        /// <returns>client_assertion</returns>
        private static string ClientAssertion(IdPClient client, string clientId, string issuer)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            return JwsSigner.SignPS256(client, new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", issuer },
                { "jti", Guid.NewGuid().ToString("N") },
                { "iat", now },
                { "exp", now + 300 }
            });
        }

        /// <summary>認可コードの引き換えのフォーム（client_assertion は呼ぶたびに作る。jti は使い捨て）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="issuer">issuer</param>
        /// <param name="code">認可コード</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> CodeForm(IdPClient client, ClientRegistration reg, string issuer, string code)
        {
            return new Dictionary<string, string>()
            {
                { "grant_type", "authorization_code" },
                { "code", code },
                { "code_verifier", Fapi2AuthorizationCodeExpiryTests.Verifier },
                { "redirect_uri", reg.RedirectUri },
                { "client_assertion_type", Fapi2AuthorizationCodeExpiryTests.JwtBearerAssertionType },
                { "client_assertion", Fapi2AuthorizationCodeExpiryTests.ClientAssertion(client, reg.ClientId, issuer) }
            };
        }

        /// <summary>fapi2 の登録で、PKCE（S256）の認可コードを得る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <returns>認可コード</returns>
        private static async Task<string> AuthorizeFapi2Async(IdPClient client, ClientRegistration reg)
        {
            //  **PAR に預けてから認可する**（fapi2 は、PAR を使わない認可要求を断る。FAPI 2.0 Security Profile §5.3.2.2 の 3。#497）。
            AuthZResponse authz = await Flows.AuthorizeCodeViaParAsync(client, reg, "PS256", redirectUri: reg.RedirectUri,
                extra: new Dictionary<string, string>()
                {
                    { "code_challenge", Fapi2AuthorizationCodeExpiryTests.Challenge },
                    { "code_challenge_method", "S256" }
                });

            Assert.False(string.IsNullOrEmpty(authz.Code),
                "前提: fapi2 の認可コードが取得できること（" + authz.ToString() + "）");

            return authz.Code;
        }

        /// <summary>refresh_token の更新のフォーム</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="issuer">issuer</param>
        /// <param name="refreshToken">refresh_token</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> RefreshForm(IdPClient client, ClientRegistration reg, string issuer, string refreshToken)
        {
            return new Dictionary<string, string>()
            {
                { "grant_type", "refresh_token" },
                { "refresh_token", refreshToken },
                { "client_assertion_type", Fapi2AuthorizationCodeExpiryTests.JwtBearerAssertionType },
                { "client_assertion", Fapi2AuthorizationCodeExpiryTests.ClientAssertion(client, reg.ClientId, issuer) }
            };
        }
        #endregion
    }
}