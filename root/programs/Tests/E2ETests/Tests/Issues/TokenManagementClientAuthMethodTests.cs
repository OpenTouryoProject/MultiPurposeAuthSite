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
//* クラス名        ：TokenManagementClientAuthMethodTests
//* クラス日本語名  ：RT-504 /revoke・/introspect も、クライアント認証の証明を登録種別と突き合わせる（FAPI 1.0 Advanced §5.2.2 の 14）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/09  玄人 幸道         新規（#504）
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
    /// RT-504. **`/revoke`・`/introspect` も、クライアント認証の証明を、登録種別と突き合わせる**。
    /// </summary>
    /// <remarks>
    /// **FAPI 1.0 Advanced §5.2.2 の 14 は、クライアント認証を MTLS か `private_key_jwt` に限る**（FAPI 2.0 も同じ）。
    /// **RFC 7009 §2.1 は、トークン エンドポイントと同じ（RFC 6749 §2.3 の）クライアント認証を求める。RFC 7662 §2.1 は「何らかの認可」を求め、MPAS は同じクライアント認証にしている**（#239）ので、
    /// **トークン エンドポイントと同じ表（`ClientModePolicy`）の、どれかの経路で許す証明だけを通す**（#504 の決め）。
    /// **以前は証明を捨てていた**ので、方法を明示していない fapi1 の登録などが、秘密で取り消し・照会できた（#503 の派生で見つけた）。
    ///
    /// - **トークンの値は、発行していない値**にする（通る側は、照会なら `active=false`、取り消しなら空の 200。RFC 7662 §2.2・RFC 7009 §2.2）。
    ///   **断る理由を、認証の証明に絞るため**（トークンの持ち主の照合より前に断る）
    /// - **断る側は 3 つ**：fapi1（`FAPI1_Client`。方法を明示しない。Basic）、fapi2（`TestClient_47`。`client_secret_post`）、fapi_ciba（`TestClient4_8`。`client_secret_basic`）
    /// - **対照は 3 つ**：`private_key_jwt` の fapi2（`FAPI2_Client`。PS256）・fapi_ciba（`FAPI_CIBA_Client`。EC の鍵。ES256）と、秘密の normal（`TestClient`）
    /// </remarks>
    public class TokenManagementClientAuthMethodTests : TargetTestBase
    {
        /// <summary>発行していないトークンの値</summary>
        private const string NotIssuedToken = "rt504-not-an-issued-token";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public TokenManagementClientAuthMethodTests(ITestOutputHelper output) : base(output) { }

        #region RT-504.1

        /// <summary>RT-504.1 /introspect は、FAPI の登録の client_secret の認証を unauthorized_client で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50401_introspectはFAPIの登録の秘密の認証を断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-504.1",
                    "**/introspect は、fapi1・fapi2・fapi_ciba の登録の `client_secret` の認証を `unauthorized_client`（400）で断る。`private_key_jwt` の fapi2・fapi_ciba と、`client_secret` の normal の登録は、従来どおり照会できる（発行していない値なので active=false）**",
                    "**FAPI 1.0 Advanced §5.2.2 の 14 は、機密クライアントの認証を MTLS か private_key_jwt に限る**（口を名指ししないので、MPAS はクライアントを認証するすべての口に当てる。#504 の決め）。"
                    + "**RFC 7662 §2.1 は「何らかの認可」を求め、MPAS はトークン エンドポイントと同じクライアント認証にしている**（#239）ので、同じ表（`ClientModePolicy`）のどれかの経路で許す証明だけを通す。"
                    + "**資格情報は正しいので、RFC 7662 §2.3 の 401（資格情報が無効）ではなく、RFC 6749 §5.2 の unauthorized_client（400）で断る。****以前は証明を捨てていた。**",
                    "FAPI 1.0 Advanced §5.2.2 / RFC 7662 §2.1・§2.2・§2.3 / RFC 6749 §5.2 / #504");

                await TokenManagementClientAuthMethodTests.RunAsync(r, client, "/introspect",
                    (res, label) =>
                    {
                        r.VerifyEqual(label + " : HTTP 200", "200", ((int)res.StatusCode).ToString());
                        r.Verify(label + " : active=false（発行していない値。JSON の真偽値）", res.KindOf("active") == JsonValueKind.False,
                            "false", "active=" + (res.String("active") ?? "（無い）") + "（" + res.KindOf("active") + "）");
                    });

                r.Done();
            }
        }

        #endregion

        #region RT-504.2

        /// <summary>RT-504.2 /revoke は、FAPI の登録の client_secret の認証を unauthorized_client で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50402_revokeはFAPIの登録の秘密の認証を断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-504.2",
                    "**/revoke は、fapi1・fapi2・fapi_ciba の登録の `client_secret` の認証を `unauthorized_client`（400）で断る。`private_key_jwt` の fapi2・fapi_ciba と、`client_secret` の normal の登録は、従来どおり取り消せる（発行していない値でも 200）**",
                    "**FAPI 1.0 Advanced §5.2.2 の 14 は、機密クライアントの認証を MTLS か private_key_jwt に限る**（口を名指ししないので、MPAS はクライアントを認証するすべての口に当てる。#504 の決め）。"
                    + "**RFC 7009 §2.1 は、トークン エンドポイントと同じ（RFC 6749 §2.3 の）クライアント認証を求める**ので、同じ表（`ClientModePolicy`）のどれかの経路で許す証明だけを通す。"
                    + "**エラーは RFC 6749 §5.2 に従う**（RFC 7009 §2.2.1）。**以前は証明を捨てていた。**",
                    "FAPI 1.0 Advanced §5.2.2 / RFC 7009 §2.1・§2.2・§2.2.1 / RFC 6749 §5.2 / #504");

                await TokenManagementClientAuthMethodTests.RunAsync(r, client, "/revoke",
                    (res, label) =>
                    {
                        r.VerifyEqual(label + " : HTTP 200", "200", ((int)res.StatusCode).ToString());
                        r.Verify(label + " : エラーを返さない", string.IsNullOrEmpty(res.Error),
                            "エラー無し", string.IsNullOrEmpty(res.Error) ? "エラー無し" : "**error=" + res.Error + "**");
                    });

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>断る 3 つと、通る 3 つを送って確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="path">口（/introspect・/revoke）</param>
        /// <param name="verifyAccepted">通る側の確かめ</param>
        /// <returns>Task</returns>
        private static async Task RunAsync(TestReport r, IdPClient client, string path,
            Action<JsonResponse, string> verifyAccepted)
        {
            ClientRegistration fapi1 = Flows.Registration(client, KnownClients.Fapi1Client);
            ClientRegistration fapi2Secret = Flows.InjectedRegistration(client, KnownClients.TestClient_47);
            ClientRegistration cibaSecret = Flows.InjectedRegistration(client, KnownClients.TestClient4_8);
            ClientRegistration fapi2 = Flows.Registration(client, KnownClients.Fapi2Client);
            ClientRegistration ciba = Flows.Registration(client, KnownClients.FapiCibaClient);
            ClientRegistration normal = Flows.Registration(client, KnownClients.TestClient);

            r.Target("POST " + path + "（断る：" + KnownClients.Fapi1Client + "（fapi1。方法を明示しない。Basic）・"
                + KnownClients.TestClient_47 + "（fapi2。client_secret_post）・" + KnownClients.TestClient4_8 + "（fapi_ciba。client_secret_basic）。"
                + "対照：" + KnownClients.Fapi2Client + "（fapi2。private_key_jwt）・" + KnownClients.FapiCibaClient + "（fapi_ciba。private_key_jwt）・"
                + KnownClients.TestClient + "（normal。Basic））");

            r.Step("(1) fapi1 : client_secret（Basic）で認証する");

            TokenManagementClientAuthMethodTests.VerifyRejected(r, "fapi1",
                await client.PostJsonWithBasicAuthAsync(path, TokenManagementClientAuthMethodTests.Form(), fapi1.ClientId, fapi1.ClientSecret));

            r.Step("(2) fapi2 : client_secret（本文。client_secret_post の登録）で認証する");

            Dictionary<string, string> post = TokenManagementClientAuthMethodTests.Form();
            post["client_id"] = fapi2Secret.ClientId;
            post["client_secret"] = fapi2Secret.ClientSecret;

            TokenManagementClientAuthMethodTests.VerifyRejected(r, "fapi2（client_secret_post）",
                await client.PostJsonAsync(path, post));

            r.Step("(3) fapi_ciba : client_secret（Basic。client_secret_basic の登録）で認証する");

            TokenManagementClientAuthMethodTests.VerifyRejected(r, "fapi_ciba（client_secret_basic）",
                await client.PostJsonWithBasicAuthAsync(path, TokenManagementClientAuthMethodTests.Form(), cibaSecret.ClientId, cibaSecret.ClientSecret));

            r.Step("(4) 対照 : private_key_jwt の fapi2 の登録は、client_assertion（PS256）で通る");

            Dictionary<string, string> assertion = TokenManagementClientAuthMethodTests.Form();
            assertion["client_assertion_type"] = IdPClient.JwtBearerClientAssertionType;
            assertion["client_assertion"] = client.ClientAssertion(fapi2.ClientId, "PS256");

            verifyAccepted(await client.PostJsonAsync(path, assertion), "fapi2（private_key_jwt）");

            r.Step("(5) 対照 : private_key_jwt の fapi_ciba の登録は、client_assertion（ES256。EC の鍵）で通る");

            Dictionary<string, string> cibaAssertion = TokenManagementClientAuthMethodTests.Form();
            cibaAssertion["client_assertion_type"] = IdPClient.JwtBearerClientAssertionType;
            cibaAssertion["client_assertion"] = client.ClientAssertion(ciba.ClientId, "ES256");

            verifyAccepted(await client.PostJsonAsync(path, cibaAssertion), "fapi_ciba（private_key_jwt）");

            r.Step("(6) 対照 : normal の登録は、従来どおり client_secret（Basic）で通る");

            verifyAccepted(await client.PostJsonWithBasicAuthAsync(path, TokenManagementClientAuthMethodTests.Form(), normal.ClientId, normal.ClientSecret),
                "normal（client_secret）");
        }

        /// <summary>unauthorized_client（400）で断ったことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">何の要求か</param>
        /// <param name="res">応答</param>
        private static void VerifyRejected(TestReport r, string label, JsonResponse res)
        {
            r.VerifyEqual(label + " : HTTP 400", "400", ((int)res.StatusCode).ToString());
            r.VerifyEqual(label + " : unauthorized_client", "unauthorized_client", res.Error ?? "（無い）");
            r.Verify(label + " : 断る理由は、このクライアントに許されない認証の方法であること（error_description）",
                (res.ErrorDescription ?? "").Contains("not allowed for this client"),
                "… not allowed for this client.", res.ErrorDescription ?? "（無い）");
        }

        /// <summary>送るフォーム（発行していないトークンの値。クライアント認証の値は含まない）</summary>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> Form()
        {
            return new Dictionary<string, string>()
            {
                { "token", TokenManagementClientAuthMethodTests.NotIssuedToken },
                { "token_type_hint", "access_token" }
            };
        }

        #endregion
    }
}
