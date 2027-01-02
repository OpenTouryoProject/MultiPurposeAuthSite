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
//* クラス名        ：EncryptionKeyLengthTests
//* クラス日本語名  ：RT-482 id_token を暗号化する RSA の鍵が 2048 ビットより短ければ、その登録の要求を断る（RFC 7518 §4.2・§4.3）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#482）
//*  2027/01/01  玄人 幸道         EC の鍵を、画面の POST ではなく動的登録の jwks で入れるようにした（#648）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-482. **fapi2 の登録の、id_token を暗号化する RSA の鍵が 2048 ビットより短ければ、その登録の要求を断る**。
    /// </summary>
    /// <remarks>
    /// **RFC 7518 §4.2・§4.3 は、RSA-OAEP に 2048 ビット以上の鍵を求める**（MUST）。
    /// **以前は、署名の検証の鍵（#477）だけを見ており、暗号化の鍵は長さを見ずに使っていた。**
    ///
    /// **認証は EC の鍵（ES256 の `client_assertion`）で行う** — 短い RSA の鍵は、認証には使えない（#477）ので、
    /// **短い RSA の鍵で暗号化が起きうるのは、RSA の鍵を暗号化のためだけに登録した場合**である。
    /// **管理画面で登録する**（動的登録は `client_mode` を `normal` に決める）。**EC の鍵の欄は画面に無い**が、送れば保存される（追加のとき）。
    /// **鍵はテストの中で作る**（短い鍵を構成ファイルに置かない。#477 と同じ）。
    /// </remarks>
    public class EncryptionKeyLengthTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public EncryptionKeyLengthTests(ITestOutputHelper output) : base(output) { }

        #region RT-482.1

        /// <summary>RT-482.1 暗号化の RSA の鍵が 2048 ビットより短い fapi2 の登録には、トークンを出さない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48201_暗号化のRSAの鍵が短いfapi2の登録にはトークンを出さない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-482.1",
                    "**id_token を暗号化する RSA の鍵が 1024 ビットの fapi2 の登録は、認可コードの引き換えで unauthorized_client になり、トークンを出さない。2048 ビットの鍵なら、暗号化した id_token（JWE）を出す**",
                    "**RFC 7518 §4.2・§4.3 は、RSA-OAEP に 2048 ビット以上の鍵を求める**（MUST）。"
                    + "**以前は鍵の長さを見ずに、短い鍵で id_token を暗号化していた。** "
                    + "**暗号化せずに返すことはしない**（暗号化を求める登録に、平文の id_token を返さない。#482 の決め）。",
                    "RFC 7518 §4.2 / RFC 7518 §4.3 / #482");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt4821_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string password = admin.Config.Get("TestUserPWD");

                //  **クライアント登録の画面は Admin 以上でなければ開かない。**
                HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "Admin");

                Assert.True(created.StatusCode == HttpStatusCode.Found || created.StatusCode == HttpStatusCode.Redirect,
                    "前提: 利用者を作れること");

                r.Target("動的登録（jwks に EC の鍵）→ 管理画面（/Manage/AddSaml2OAuth2Data）で fapi2 に直したクライアント（private_key_jwt。認証は EC の鍵、暗号化は RSA の鍵）"
                    + " → POST /par → GET /authorize → POST /token（ES256 の client_assertion ＋ DPoP）");

                try
                {
                    using (IdPClient client = this.Client(targetKey))
                    {
                        Assert.True(await client.TrySignInAsync(name, password), "前提: サインインできること");

                        using (RSA weak = RSA.Create(1024))
                        using (RSA strong = RSA.Create(2048))
                        {
                            r.Step("(1) 暗号化の鍵が 1024 ビットの fapi2 の登録は、引き換えで断る");

                            JsonResponse rejected = await EncryptionKeyLengthTests.ExchangeAsync(r, client, weak);

                            r.VerifyEqual("**HTTP の状態は 400**", "400", ((int)rejected.StatusCode).ToString());
                            r.VerifyEqual("**error は unauthorized_client**", "unauthorized_client", rejected.Error ?? "（無い）");

                            string description = rejected.ErrorDescription ?? "";

                            r.Verify("**error_description は、鍵の長さが理由だと書く**", description.Contains("2048"),
                                "2048 を含む", string.IsNullOrEmpty(description) ? "（無い）" : description);
                            r.Verify("**access_token・id_token を出さない**",
                                string.IsNullOrEmpty(rejected.AccessToken) && string.IsNullOrEmpty(rejected.IdToken),
                                "出さない", string.IsNullOrEmpty(rejected.AccessToken) && string.IsNullOrEmpty(rejected.IdToken) ? "出さない" : "**出した**");

                            r.Step("(2)（対照）暗号化の鍵が 2048 ビットなら、暗号化した id_token（JWE。5 つの部分）を出す");

                            JsonResponse ok = await EncryptionKeyLengthTests.ExchangeAsync(r, client, strong);

                            r.VerifyEqual("HTTP の状態は 200", "200", ((int)ok.StatusCode).ToString());

                            int parts = string.IsNullOrEmpty(ok.IdToken) ? 0 : ok.IdToken.Split('.').Length;

                            r.VerifyEqual("id_token は JWE（5 つの部分）", "5", parts.ToString());
                        }
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>管理画面で登録するクライアントの折り返し先（取りに行かない）</summary>
        private const string RedirectUri = "https://rp.e2e.example/rt482/callback";

        /// <summary>RFC 7636 附録 B の例</summary>
        private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>RFC 7636 附録 B の例（SHA256(verifier) を BASE64URL したもの）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>暗号化の鍵を rsa にした fapi2 のクライアントを登録し、認可コードを取って引き換える</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient（Admin の利用者でサインイン済み）</param>
        /// <param name="rsa">暗号化の鍵</param>
        /// <returns>トークン エンドポイントの応答</returns>
        private static async Task<JsonResponse> ExchangeAsync(TestReport r, IdPClient client, RSA rsa)
        {
            //  **EC の公開鍵は、画面に欄が無い**ので、**動的登録の `jwks` で入れる**（#648 で、画面の POST からは入らなくした。
            //    以前は、画面の POST に欄の無い `JwkECDsaPublickey` を足して入れていた）。
            //    **登録種別（fapi2）と暗号化の RSA の鍵は、画面で直す**（動的登録は登録種別を normal に決める。
            //    **画面の保存は、欄の無い EC の鍵を現行の行から持ち越す**。`RT-307.28`）。
            JsonResponse created = await DynamicClientRegistration.RegisterOwnedAsync(client,
                "{\"redirect_uris\":[\"" + EncryptionKeyLengthTests.RedirectUri + "\"],"
                + "\"token_endpoint_auth_method\":\"private_key_jwt\","
                + "\"jwks\":{\"keys\":[" + JwsSigner.PublicEcJwk(client) + "]}}");

            Assert.True((int)created.StatusCode == 201, "前提: 動的登録で EC の鍵を登録できること（HTTP " + (int)created.StatusCode + "）");

            string clientId = created.String("client_id");

            //  **列が持つのは「JWK 1 本を Base64URL にしたもの」**（`JwtUtil.EncodeRegisteredJwk`）。**画面は入力をそのまま保存する。**
            Dictionary<string, string> form = ManageClientRegistration.Harvest(
                await ManageClientRegistration.OpenEditAsync(client, clientId));

            form["RedirectUriCode"] = EncryptionKeyLengthTests.RedirectUri;
            form["ClientMode"] = "fapi2";
            form["TokenEndpointAuthMethod"] = "private_key_jwt";
            form["JwkRsaPublickey"] = EncryptionKeyLengthTests.Registered(EncryptionKeyLengthTests.PublicJwkOf(rsa));

            await ManageClientRegistration.PostAsync(client, form, "submit.Add");

            Dictionary<string, string> saved = ManageClientRegistration.Harvest(
                await ManageClientRegistration.OpenEditAsync(client, clientId));

            Assert.True(ManageClientRegistration.Value(saved, "ClientMode") == "fapi2",
                "前提: 管理画面で fapi2 の登録に直せること（ClientMode=" + (ManageClientRegistration.Value(saved, "ClientMode") ?? "（無い）") + "）");

            ClientRegistration reg = new ClientRegistration()
            {
                ClientId = clientId,
                RedirectUri = EncryptionKeyLengthTests.RedirectUri
            };

            //  **PAR に預けてから認可する**（fapi2。#497）。**認証は ES256**（EC の鍵）。
            AuthZResponse authz = await Flows.AuthorizeCodeViaParAsync(
                client, reg, "ES256", scope: "openid", redirectUri: reg.RedirectUri,
                extra: new Dictionary<string, string>()
                {
                    { "code_challenge", EncryptionKeyLengthTests.Challenge },
                    { "code_challenge_method", "S256" }
                });

            Assert.False(string.IsNullOrEmpty(authz.Code),
                "前提: " + rsa.KeySize + " ビットの登録で code が発行されること（" + authz.ToString() + "）");

            //  **fapi2 は送信者に縛れないトークンを出さない**（#429）ので、DPoP を添える。
            return await client.TokenWithDPoPAsync(new Dictionary<string, string>()
            {
                { "grant_type", "authorization_code" },
                { "code", authz.Code },
                { "redirect_uri", reg.RedirectUri },
                { "code_verifier", EncryptionKeyLengthTests.Verifier },
                { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                { "client_assertion", client.ClientAssertion(reg.ClientId, "ES256") }
            });
        }

        /// <summary>RSA の公開鍵だけの JWK（JSON）</summary>
        /// <param name="rsa">RSA</param>
        /// <returns>JWK の JSON</returns>
        private static string PublicJwkOf(RSA rsa)
        {
            RSAParameters p = rsa.ExportParameters(false);

            return JsonSerializer.Serialize(new Dictionary<string, string>()
            {
                { "kty", "RSA" },
                { "use", "enc" },
                { "n", Base64Url.Encode(p.Modulus) },
                { "e", Base64Url.Encode(p.Exponent) }
            });
        }

        /// <summary>登録の列の形（JWK を Base64URL にしたもの）</summary>
        /// <param name="jwkJson">JWK の JSON</param>
        /// <returns>Base64URL</returns>
        private static string Registered(string jwkJson)
        {
            return Base64Url.Encode(Encoding.UTF8.GetBytes(jwkJson));
        }

        #endregion
    }
}
