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
//* クラス名        ：Fapi1SenderConstraintTests
//* クラス日本語名  ：RT-499 fapi1 の登録は、送信者に縛れないトークン要求を断る（FAPI 1.0 Advanced §5.2.2 の 5）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/08  玄人 幸道         新規（#499）
//*  2026/12/09  玄人 幸道         fapi1 の認可コードを、/ros に預けた Request Object で取る（fapi1 は署名した Request Object が必須になった。#498）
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
    /// RT-499. **fapi1 の登録は、登録の項目によらず、送信者に縛れない（DPoP の証明も証明書も無い）トークン要求を断る**。
    /// </summary>
    /// <remarks>
    /// **FAPI 1.0 Advanced §5.2.2 の 5**：送信者に縛ったアクセス トークンだけを出す。
    /// **#429 は FAPI 2.0 の規定として fapi2 だけに入れ、fapi1 には横展開していなかった**（#496 の棚卸しで見つけた）。
    /// **縛り方は、fapi2 と同じく DPoP の鍵か証明書**（FAPI 1.0 は MTLS を扱うことを求め、DPoP には触れない）。
    ///
    /// | | 経路 | 測ること |
    /// |---|---|---|
    /// | **`RT-499.1`** | 認可コード | **縛りが無ければ `invalid_request`。断られた code は使っておらず、DPoP の証明を添えれば引き換えられる** |
    /// | **`RT-499.2`** | refresh_token | **縛りが無ければ `invalid_request`。添えれば更新できる** |
    ///
    /// - **client_secret の fapi1 は、従来どおり `unauthorized_client`**（許されない組み合わせには、この強制を掛けない。`FA-1.1`・`FA-1.2`）
    /// - **fapi_ciba は `RT-502.1`、fapi2 は `RT-429.*`**
    /// - クライアントは `FAPI1_PrivateKeyJwt_Client`（fapi1・`private_key_jwt`。縛りの登録の項目は立てていない）。
    ///   **PKCE だけの引き換え（#500）と混ぜないため**、クライアント認証の在る登録で測る
    /// </remarks>
    public class Fapi1SenderConstraintTests : TargetTestBase
    {
        /// <summary>client_assertion_type（RFC 7523 §2.2）</summary>
        private const string JwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

        /// <summary>code_verifier（RFC 7636 Appendix B）</summary>
        private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>Verifier の S256（RFC 7636 Appendix B）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public Fapi1SenderConstraintTests(ITestOutputHelper output) : base(output) { }

        #region RT-499.1

        /// <summary>RT-499.1 fapi1 の認可コードの引き換えは、送信者に縛れなければ断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT49901_fapi1の認可コードは縛りが無ければ断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-499.1",
                    "**fapi1 の登録の認可コードの引き換えは、DPoP の証明も証明書も無ければ `invalid_request` で断る。断られた code は使っておらず、DPoP の証明を添えれば引き換えられる**",
                    "**FAPI 1.0 Advanced は、送信者に縛ったトークンだけを出すことを求める**（§5.2.2 の 5）。"
                    + "**以前は、縛りの登録の項目を立てていない fapi1 の登録に、Bearer のトークンを出していた**（#429 は fapi2 だけだった）。"
                    + "**断るのは code を使う前**（断られた後に、同じ code でやり直せる。`RT-429.1` と同じ）。",
                    "FAPI 1.0 Advanced §5.2.2 / #499");

                ClientRegistration reg = Flows.Registration(client, KnownClients.Fapi1PrivateKeyJwtClient);
                string issuer = await client.IssuerAsync();

                r.Target("POST /token（grant_type=authorization_code。client_name=" + KnownClients.Fapi1PrivateKeyJwtClient + "。fapi1。private_key_jwt）");

                r.Step("(1) PKCE（S256）・JARM で認可コードを得る");

                string code = await Fapi1SenderConstraintTests.CodeAsync(client, reg);

                Assert.False(string.IsNullOrEmpty(code), "前提: 認可コードが取得できること");

                r.Step("(2) DPoP の証明を添えずに引き換える");

                JsonResponse bare = await client.TokenAsync(Fapi1SenderConstraintTests.CodeForm(client, reg, issuer, code));

                Fapi1SenderConstraintTests.VerifyRejected(r, bare);

                r.Step("(3) 同じ code を、DPoP の証明を添えて引き換える（client_assertion は作り直す）");

                JsonResponse token = await client.TokenWithDPoPAsync(
                    Fapi1SenderConstraintTests.CodeForm(client, reg, issuer, code));

                r.VerifyEqual("HTTP 200（断られた code は使っていない）", "200", ((int)token.StatusCode).ToString());
                r.VerifyEqual("token_type が DPoP", "DPoP", token.String("token_type") ?? "（無し）");

                r.Done();
            }
        }

        #endregion

        #region RT-499.2

        /// <summary>RT-499.2 fapi1 の refresh_token の更新は、送信者に縛れなければ断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT49902_fapi1のrefresh_tokenは縛りが無ければ断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-499.2",
                    "**fapi1 の登録の refresh_token の更新は、DPoP の証明も証明書も無ければ `invalid_request` で断り、DPoP の証明を添えれば更新できる**",
                    "**更新で出す access_token も、送信者に縛ったものだけにする**（FAPI 1.0 Advanced §5.2.2 の 5）。"
                    + "**引き換えだけを縛っても、更新で Bearer のトークンが出れば同じこと**（`RT-429.2` と同じ）。",
                    "FAPI 1.0 Advanced §5.2.2 / #499");

                ClientRegistration reg = Flows.Registration(client, KnownClients.Fapi1PrivateKeyJwtClient);
                string issuer = await client.IssuerAsync();

                r.Target("POST /token（grant_type=refresh_token。client_name=" + KnownClients.Fapi1PrivateKeyJwtClient + "。fapi1。private_key_jwt）");

                r.Step("(1) DPoP の証明を添えて、認可コードを引き換える（refresh_token を得る）");

                string code = await Fapi1SenderConstraintTests.CodeAsync(client, reg);

                Assert.False(string.IsNullOrEmpty(code), "前提: 認可コードが取得できること");

                JsonResponse first = await client.TokenWithDPoPAsync(
                    Fapi1SenderConstraintTests.CodeForm(client, reg, issuer, code));

                Assert.False(string.IsNullOrEmpty(first.RefreshToken),
                    "前提: refresh_token が返ること（" + first.ToString() + "）");

                r.Step("(2) DPoP の証明を添えずに更新する");

                JsonResponse bare = await client.TokenAsync(
                    Fapi1SenderConstraintTests.RefreshForm(client, reg, issuer, first.RefreshToken));

                Fapi1SenderConstraintTests.VerifyRejected(r, bare);

                r.Step("(3) DPoP の証明を添えて更新する");

                JsonResponse refreshed = await client.TokenWithDPoPAsync(
                    Fapi1SenderConstraintTests.RefreshForm(client, reg, issuer, first.RefreshToken));

                r.VerifyEqual("HTTP 200", "200", ((int)refreshed.StatusCode).ToString());
                r.VerifyEqual("token_type が DPoP", "DPoP", refreshed.String("token_type") ?? "（無し）");

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>断られたことを確かめる（invalid_request・理由・トークンを出さない）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="res">応答</param>
        private static void VerifyRejected(TestReport r, JsonResponse res)
        {
            r.VerifyEqual("invalid_request", "invalid_request", res.Error ?? "（無い）");
            r.Verify("断る理由は、送信者の拘束が無いこと（error_description）",
                (res.ErrorDescription ?? "").Contains("sender-constrained"),
                "sender-constrained …", res.ErrorDescription ?? "（無い）");
            r.Verify("トークンを出さない", string.IsNullOrEmpty(res.AccessToken),
                "出さない", string.IsNullOrEmpty(res.AccessToken) ? "出さない" : "**出した**");
        }

        /// <summary>PKCE（S256）・JARM で認可コードを得る（fapi1 は JARM の要求だけを受ける。#381）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <returns>認可コード（得られなければ null）</returns>
        private static async Task<string> CodeAsync(IdPClient client, ClientRegistration reg)
        {
            //  **fapi1 の登録は、署名した Request Object を伴わない認可要求を断る**ので、/ros に預けてから認可する（FAPI 1.0 Advanced §5.2.2 の 1。#498）。
            AuthZResponse authz = (await Flows.AuthorizeCodeViaRosAsync(client, reg, redirectUri: reg.RedirectUri,
                extra: Flows.WithJarm(new Dictionary<string, string>()
                {
                    { "code_challenge", Fapi1SenderConstraintTests.Challenge },
                    { "code_challenge_method", "S256" }
                }))).Unwrap();

            return authz.Code;
        }

        /// <summary>client_assertion（PS256。FAPI の登録は RS256 を断る。#395）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="issuer">issuer（aud）</param>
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
                { "code_verifier", Fapi1SenderConstraintTests.Verifier },
                { "redirect_uri", reg.RedirectUri },
                { "client_assertion_type", Fapi1SenderConstraintTests.JwtBearerAssertionType },
                { "client_assertion", Fapi1SenderConstraintTests.ClientAssertion(client, reg.ClientId, issuer) }
            };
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
                { "client_assertion_type", Fapi1SenderConstraintTests.JwtBearerAssertionType },
                { "client_assertion", Fapi1SenderConstraintTests.ClientAssertion(client, reg.ClientId, issuer) }
            };
        }

        #endregion
    }
}
