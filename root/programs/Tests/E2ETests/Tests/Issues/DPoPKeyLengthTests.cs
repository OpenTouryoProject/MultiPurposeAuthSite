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
//* クラス名        ：DPoPKeyLengthTests
//* クラス日本語名  ：RT-490 DPoP の証明の RSA の鍵の長さ
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規（#490）
//**********************************************************************************

using System;
using System.Collections.Generic;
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
    /// RT-490. **DPoP の証明の RSA の鍵は 2048 ビット以上**（RFC 7518 §3.3・FAPI 2.0 Security Profile §5.4.1）。
    /// </summary>
    /// <remarks>
    /// **判定は Open棟梁 の `DPoPProof.Verify`** にある（OpenTouryo#749。MPAS は `CmnDPoP` から呼ぶ）。
    /// **#477 はクライアントの鍵で署名した JWT（登録の鍵）を受け持ち、DPoP の証明（ヘッダの `jwk`）は対象外だった。**
    ///
    /// **測る口は `/token` だけ**にした。PAR（`CmnDPoP.PreVerify`）も同じ `DPoPProof.Verify` を通る。
    /// **リソースは、短い鍵に縛ったトークンを発行できない**ので、送っても「鍵が違う」で断られ、長さの判定を分けて測れない。
    ///
    /// **鍵はテストの中で作る**（1024 ビットと、対照の 2048 ビット）。**証明は自前で組み立てる**（実装のコードは使わない）。
    /// </remarks>
    public class DPoPKeyLengthTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public DPoPKeyLengthTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-490.1

        /// <summary>RT-490.1 2048 ビットより短い RSA の鍵の DPoP の証明は断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT49001_短いRSAの鍵のDPoPの証明は断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-490.1",
                    "**2048 ビットより短い RSA の鍵の DPoP の証明は、`/token` が `invalid_dpop_proof` で断る**"
                    + "（断った要求は `refresh_token` を消費しない）。**2048 ビットの鍵なら縛れる**",
                    "**短い RSA の鍵の署名は、偽造に耐える強さを求められない。** "
                    + "**その鍵に縛ったトークンは、鍵を割った者が使える**（縛りが飾りになる）。"
                    + "**断る理由が鍵の長さであること**を、説明まで確かめる（ほかの理由で断られて通っていないか）",
                    "RFC 7518 §3.3 / FAPI 2.0 Security Profile §5.4.1 / RFC 9449 §5 / #490");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);
                string tokenEndpoint = await DPoPKeyLengthTests.TokenEndpointAsync(client);

                r.Target("POST /token（`DPoP` ヘッダ付き。grant_type=refresh_token）");

                r.Step("(1) 証明なしで refresh_token を取る");

                JsonResponse plain = await Flows.RunAuthorizationCodeFlowAsync(
                    client, KnownClients.TestClient, "openid email", "nonce-rt4901");

                string refreshToken = plain.RefreshToken;

                Skip.If(string.IsNullOrEmpty(refreshToken),
                    "この配備は refresh_token を返していません（EnableRefreshToken）。");

                Dictionary<string, string> form = new Dictionary<string, string>()
                {
                    { "grant_type", "refresh_token" },
                    { "refresh_token", refreshToken },
                    { "client_id", reg.ClientId },
                    { "client_secret", reg.ClientSecret }
                };

                r.Step("(2) 1024 ビットの RSA の鍵の証明を添える");

                using (RSA weak = RSA.Create(1024))
                {
                    JsonResponse denied = await DPoPKeyLengthTests.TokenAsync(
                        client, tokenEndpoint, form, DPoPKeyLengthTests.Proof(weak, tokenEndpoint));

                    r.VerifyEqual("1024 ビット → invalid_dpop_proof",
                        "invalid_dpop_proof", denied.Error ?? "なし");

                    r.VerifyEqual("1024 ビット → 400", "400", ((int)denied.StatusCode).ToString());

                    string description = denied.ErrorDescription ?? "";

                    r.Verify("断る理由は、鍵の長さ（error_description が RSA の鍵と 2048 ビットを指す）",
                        description.IndexOf("RSA key", StringComparison.Ordinal) >= 0
                            && description.IndexOf("2048", StringComparison.Ordinal) >= 0,
                        "RSA の鍵の長さ", string.IsNullOrEmpty(description) ? "**説明が無い**" : description);
                }

                r.Step("(3) 2048 ビットの RSA の鍵の証明を添える（対照。refresh_token は消費されていない）");

                using (RSA strong = RSA.Create(2048))
                {
                    JsonResponse token = await DPoPKeyLengthTests.TokenAsync(
                        client, tokenEndpoint, form, DPoPKeyLengthTests.Proof(strong, tokenEndpoint));

                    r.VerifyEqual("2048 ビット → HTTP 200（(2) で消費されていない）",
                        "200", ((int)token.StatusCode).ToString());

                    r.VerifyEqual("token_type が DPoP", "DPoP", token.String("token_type") ?? "なし");

                    string expected = DPoPKeyLengthTests.Jkt(strong);
                    string jkt = DPoPKeyLengthTests.JktOf(token.AccessToken);

                    r.Verify("cnf.jkt が、2048 ビットの鍵の指紋と一致する",
                        !string.IsNullOrEmpty(jkt) && (jkt == expected),
                        "一致",
                        string.IsNullOrEmpty(jkt)
                            ? "**cnf.jkt が無い**" : ((jkt == expected) ? "一致" : "**違う値**"));
                }

                r.Note("**判定は Open棟梁 の `DPoPProof.Verify`**（OpenTouryo#749）。"
                    + "**PAR の口（`CmnDPoP.PreVerify`）も同じ判定を通る**ので、ここでは `/token` だけを測る。");

                r.Note("**断る理由は、Open棟梁 の説明の文面（\"RSA key\" と \"2048\" を含む）で見分けている**（割り切り）。"
                    + "`DPoPProof.Verify` は、ほかの理由でも同じ `invalid_dpop_proof` を返すので、"
                    + "見分けないと、ほかの理由で断られて通ってしまう。**部品が文面を変えたら、ここを直す。**");

                r.Done();
            }
        }

        #endregion

        #region 私的なヘルパ

        /// <summary>Discovery が広告する `/token` の URL（`htu` の期待値）</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>token_endpoint</returns>
        private static async Task<string> TokenEndpointAsync(IdPClient client)
        {
            JsonResponse res = await client.GetJsonAsync("/.well-known/openid-configuration");

            string endpoint = res.String("token_endpoint");

            Skip.If(string.IsNullOrEmpty(endpoint),
                "Discovery が token_endpoint を広告していません。");

            return endpoint;
        }

        /// <summary>証明を添えて `/token` を叩く</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="tokenEndpoint">広告された token_endpoint</param>
        /// <param name="form">フォーム</param>
        /// <param name="proof">DPoP の証明</param>
        /// <returns>JsonResponse</returns>
        private static Task<JsonResponse> TokenAsync(
            IdPClient client, string tokenEndpoint,
            IDictionary<string, string> form, string proof)
        {
            return client.PostJsonAsync(
                client.ToLocalUrl(tokenEndpoint), form,
                new Dictionary<string, string>() { { "DPoP", proof } });
        }

        /// <summary>RSA の鍵で、DPoP の証明（RS256）を作る（RFC 9449 §4.2）</summary>
        /// <param name="rsa">鍵</param>
        /// <param name="htu">宛先</param>
        /// <returns>証明</returns>
        private static string Proof(RSA rsa, string htu)
        {
            RSAParameters p = rsa.ExportParameters(false);

            Dictionary<string, object> header = new Dictionary<string, object>()
            {
                { "alg", "RS256" },
                { "typ", "dpop+jwt" },
                { "jwk", new Dictionary<string, object>()
                    {
                        { "e", Base64Url.Encode(p.Exponent) },
                        { "kty", "RSA" },
                        { "n", Base64Url.Encode(p.Modulus) }
                    }
                }
            };

            Dictionary<string, object> payload = new Dictionary<string, object>()
            {
                { "jti", Guid.NewGuid().ToString("N") },
                { "htm", "POST" },
                { "htu", htu },
                { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() }
            };

            string signingInput =
                Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(header))
                + "." + Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(payload));

            return signingInput + "." + Base64Url.Encode(rsa.SignData(
                Encoding.UTF8.GetBytes(signingInput),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        /// <summary>RSA の鍵の指紋（RFC 7638）</summary>
        /// <param name="rsa">鍵</param>
        /// <returns>BASE64URL(SHA-256(正規化した JSON))</returns>
        private static string Jkt(RSA rsa)
        {
            RSAParameters p = rsa.ExportParameters(false);

            return JwsSigner.Thumbprint(
                "{\"e\":\"" + Base64Url.Encode(p.Exponent) + "\",\"kty\":\"RSA\",\"n\":\""
                + Base64Url.Encode(p.Modulus) + "\"}");
        }

        /// <summary>access_token の `cnf.jkt`</summary>
        /// <param name="accessToken">access_token</param>
        /// <returns>jkt（無ければ空）</returns>
        private static string JktOf(string accessToken)
        {
            if (string.IsNullOrEmpty(accessToken))
            {
                return "";
            }

            JsonElement payload = Jwt.Payload(accessToken);

            if (payload.ValueKind != JsonValueKind.Object
                || !payload.TryGetProperty("cnf", out JsonElement cnf)
                || cnf.ValueKind != JsonValueKind.Object
                || !cnf.TryGetProperty("jkt", out JsonElement jkt))
            {
                return "";
            }

            return jkt.GetString() ?? "";
        }

        #endregion
    }
}
