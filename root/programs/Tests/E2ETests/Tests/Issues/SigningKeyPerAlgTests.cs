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
//* クラス名        ：SigningKeyPerAlgTests
//* クラス日本語名  ：RT-571 この認可サーバの署名の鍵を、1 つの alg でだけ使う
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規（#571）
//*  2026/12/16  玄人 幸道         RT-571.2（RS256 の鍵の kid で PS256 を名乗るトークンを受けない）と、RT-571.1 の alg ごとの access_token の /userinfo を足した（#571）
//**********************************************************************************

using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-571 この認可サーバの署名の鍵を、1 つの alg でだけ使う（#571）。
    /// </summary>
    /// <remarks>
    /// **RFC 8725 §3.1 は、1 つの鍵を、ちょうど 1 つの alg で使うことを求める**（MUST）。
    /// **以前は 1 本の RSA の鍵を RS256・RS384・RS512・PS256・PS384・PS512 の 6 つで使い**、`jwks_uri` には `alg`=RS256 の JWK 1 件だけを載せていた。
    /// **PS256・RS512 などで署名した id_token は、JWK の `alg`（RFC 7517 §4.4）と食い違っていた。**
    /// </remarks>
    public class SigningKeyPerAlgTests : TargetTestBase
    {
        /// <summary>state（固定）</summary>
        private const string State = "state-rt571";

        /// <summary>測るクライアントと、登録の alg（RS384 の登録は種データに無い）</summary>
        private static readonly KeyValuePair<string, string>[] Clients = new KeyValuePair<string, string>[]
        {
            new KeyValuePair<string, string>(KnownClients.TestClient, "RS256"),
            new KeyValuePair<string, string>(KnownClients.TestClient_8, "RS512"),
            new KeyValuePair<string, string>(KnownClients.TestClient_11, "PS256"),
            new KeyValuePair<string, string>(KnownClients.TestClient_12, "PS384"),
            new KeyValuePair<string, string>(KnownClients.TestClient_13, "PS512"),
            new KeyValuePair<string, string>(KnownClients.TestClient_9, "ES384"),
            new KeyValuePair<string, string>(KnownClients.TestClient_10, "ES512"),
        };

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SigningKeyPerAlgTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-571.1 jwks_uri に alg ごとの鍵が 1 本ずつ載り、id_token の kid はその alg の JWK を指す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT57101_algごとの鍵でid_tokenを署名する(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-571.1",
                    "jwks_uri に、広告する署名の alg ごとに `alg` を書いた JWK が 1 本ずつ載り、その alg で署名した id_token の kid は、`alg` の一致する JWK を指す（RSA の鍵も alg ごとに別）。その alg の access_token を `/userinfo` が受ける",
                    "**1 つの鍵は、1 つの alg でだけ使う**（RFC 8725 §3.1 の MUST）。"
                    + "**以前は 1 本の RSA の鍵を 6 つの alg で使い**、jwks_uri には `alg`=RS256 の JWK 1 件だけだったので、"
                    + "**PS256・RS512 などの id_token は、JWK の `alg`（RFC 7517 §4.4）と食い違っていた。**"
                    + "**検証は RP の立場で行い、JWK の `alg` がヘッダの alg と違えば検証しない**（`Jwks.Verify`）。",
                    "RFC 8725 §3.1 / RFC 7517 §4.4 / OIDC Core 1.0 §10.1 / #571");

                r.Target("GET /.well-known/openid-configuration・GET /jwkcerts / client_name="
                    + string.Join("・", System.Linq.Enumerable.Select(Clients, x => x.Key + "（" + x.Value + "）"))
                    + " / response_type=code id_token token / scope=openid");

                r.Step("(1) Discovery の id_token_signing_alg_values_supported の alg ごとに、jwkcerts に `alg` の一致する JWK が 1 本ずつ在る");

                JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");
                JsonResponse jwks = await client.GetJsonAsync("/jwkcerts");

                string[] algs = discovery.Strings("id_token_signing_alg_values_supported");

                Assert.NotNull(algs);

                foreach (string alg in algs)
                {
                    int count = SigningKeyPerAlgTests.CountKeysOf(jwks.Json, alg);

                    r.Verify("alg=" + alg + " の JWK が 1 本",
                        count == 1, "1 本", count + " 本");
                }

                r.Step("(2) RSA の JWK は、どれも `alg` を持ち、kid が互いに違う");

                List<string> rsaKids = new List<string>();
                bool allLabeled = true;

                foreach (JsonElement k in jwks.Json.GetProperty("keys").EnumerateArray())
                {
                    if (Jwt.String(k, "kty") == "RSA")
                    {
                        allLabeled &= !string.IsNullOrEmpty(Jwt.String(k, "alg"));
                        rsaKids.Add(Jwt.String(k, "kid"));
                    }
                }

                r.Verify("RSA の JWK がすべて `alg` を持つ", allLabeled, "持つ", allLabeled ? "持つ" : "**`alg` の無い JWK が在る**");

                r.Verify("RSA の JWK の kid が互いに違う（" + rsaKids.Count + " 本）",
                    new HashSet<string>(rsaKids).Count == rsaKids.Count, "違う", string.Join(" / ", rsaKids));

                r.Step("(3) 登録の alg ごとに id_token を取り、kid が `alg` の一致する JWK を指し、その鍵で検証できる。同じ alg の access_token を、この認可サーバの `/userinfo` が受ける");

                HashSet<string> kids = new HashSet<string>();

                foreach (KeyValuePair<string, string> c in Clients)
                {
                    string alg = c.Value;

                    // **TestClient_8〜_13 は構成ファイルに無い**（test.ps1 -Launch が差し込む）。
                    ClientRegistration reg = (c.Key == KnownClients.TestClient)
                        ? Flows.Registration(client, c.Key) : Flows.InjectedRegistration(client, c.Key);

                    await Flows.EnsureConsentAsync(client, reg, "openid");

                    AuthZResponse res = await client.AuthorizeAsync(new Dictionary<string, string>()
                    {
                        { "response_type", "code id_token token" },
                        { "client_id", reg.ClientId },
                        { "scope", "openid" },
                        { "redirect_uri", reg.RedirectUriToken },
                        { "state", State },
                        { "nonce", "nonce-rt571" },
                        { "prompt", "none" }
                    });

                    string idToken = res.Get("id_token");

                    Assert.False(string.IsNullOrEmpty(idToken),
                        "前提: id_token が返ること（" + alg + "）：" + res.ToString());

                    string kid = Jwt.String(Jwt.Header(idToken), "kid") ?? "（無し）";
                    kids.Add(kid);

                    r.VerifyEqual(alg + "：id_token の alg が登録の値",
                        alg, Jwt.String(Jwt.Header(idToken), "alg") ?? "（無し）");

                    r.VerifyEqual("**" + alg + "：kid の指す JWK の `alg` が、ヘッダの alg と同じ**",
                        alg, SigningKeyPerAlgTests.AlgOfKid(jwks.Json, kid) ?? "（kid=" + kid + " の JWK が無いか、`alg` が無い）");

                    Jwks.Result verify = Jwks.Verify(idToken, jwks.Json);

                    r.Verify(alg + "：kid の JWK で検証できる", verify.Verified, "検証できる", verify.Detail);

                    //  **正しく発行したトークンは、JWK の `alg` を照らす検証（`JwsFactory.MatchJwkAlg`）でも通る**（RT-571.2 の対照。別モデルのレビューの指摘）。
                    string accessToken = res.Get("access_token");

                    Assert.False(string.IsNullOrEmpty(accessToken), "前提: access_token が返ること（" + alg + "）");

                    r.VerifyEqual(alg + "：access_token の alg が登録の値",
                        alg, Jwt.String(Jwt.Header(accessToken), "alg") ?? "（無し）");

                    JsonResponse userInfo = await client.UserInfoAsync(accessToken);

                    r.VerifyEqual(alg + "：その access_token で /userinfo が通る", "200", ((int)userInfo.StatusCode).ToString());
                }

                r.Verify("**7 つの alg の id_token の kid が、互いに違う**（alg ごとに別の鍵）",
                    kids.Count == Clients.Length, Clients.Length + " 種類", kids.Count + " 種類");

                r.Note("**同梱の構成ファイルは、RSA の 6 つの alg に別々の鍵を持つ**（`RsaPfxFilePath`・`Rs384PfxFilePath` ほか）。"
                    + "**鍵を設定していない alg は、広告・登録・発行しない**（`SigningKeys.AvailableAlgs`）。");

                r.Done();
            }
        }

        /// <summary>RT-571.2 RS256 の鍵（kid）で PS256 を名乗るトークンを、/userinfo と id_token_hint で受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT57102_RS256の鍵でPS256を名乗るトークンを受けない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-571.2",
                    "この認可サーバが RS256 で出した access_token・id_token を、**同じ RS256 の鍵で PS256 として署名し直し、ヘッダの alg を PS256・kid を RS256 の鍵のまま**にしたものは、"
                    + "`/userinfo` が 401 で断り、`id_token_hint` としても `invalid_request` で断る（元のトークンは通る）",
                    "**1 つの鍵は、1 つの alg でだけ使い、暗号の処理のときにそれを確かめる**（RFC 8725 §3.1 の MUST）。"
                    + "**以前は kid で引いた JWK の鍵の種類（RSA）だけを見て、ヘッダの alg（PS256）で検証していた**ので、RS256 の鍵で作った PS256 の署名も通った。"
                    + "**JWK の `alg`（RFC 7517 §4.4）がヘッダの alg と違えば、その JWK で検証しない**（Open棟梁 の `JwsFactory.MatchJwkAlg`）。",
                    "RFC 8725 §3.1 / RFC 7517 §4.4 / OIDC Core 1.0 §3.1.2.2 / #571");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("GET /userinfo・GET /authorize（id_token_hint。prompt=none）/ client_name=" + KnownClients.TestClient
                    + "（id_token_signed_response_alg は RS256）/ 署名し直す鍵は構成ファイルの RsaPfxFilePath（この認可サーバの RS256 の鍵）");

                await Flows.EnsureConsentAsync(client, reg, "openid");

                r.Step("(1) RS256 の access_token・id_token を取る（kid は alg=RS256 の JWK）");

                AuthZResponse res = await client.AuthorizeAsync(new Dictionary<string, string>()
                {
                    { "response_type", "code id_token token" },
                    { "client_id", reg.ClientId },
                    { "scope", "openid" },
                    { "redirect_uri", reg.RedirectUriToken },
                    { "state", State },
                    { "nonce", "nonce-rt57102" },
                    { "prompt", "none" }
                });

                string accessToken = res.Get("access_token");
                string idToken = res.Get("id_token");

                Assert.False(string.IsNullOrEmpty(accessToken) || string.IsNullOrEmpty(idToken),
                    "前提: access_token と id_token が返ること：" + res.ToString());

                JsonResponse jwks = await client.GetJsonAsync("/jwkcerts");

                foreach (KeyValuePair<string, string> t in new Dictionary<string, string>()
                {
                    { "access_token", accessToken }, { "id_token", idToken }
                })
                {
                    string kid = Jwt.String(Jwt.Header(t.Value), "kid") ?? "（無し）";

                    Assert.True(Jwt.String(Jwt.Header(t.Value), "alg") == "RS256",
                        "前提: " + t.Key + " の alg が RS256 であること");
                    Assert.True(SigningKeyPerAlgTests.AlgOfKid(jwks.Json, kid) == "RS256",
                        "前提: " + t.Key + " の kid の JWK の alg が RS256 であること（kid=" + kid + "）");
                }

                string forgedAccessToken = SigningKeyPerAlgTests.ResignAsPS256(client, accessToken);
                string forgedIdToken = SigningKeyPerAlgTests.ResignAsPS256(client, idToken);

                r.Step("(2) /userinfo：元の access_token は 200、PS256 を名乗るものは 401");

                JsonResponse ok = await client.UserInfoAsync(accessToken);

                r.VerifyEqual("元の access_token（RS256）は通る", "200", ((int)ok.StatusCode).ToString());

                JsonResponse ng = await client.UserInfoAsync(forgedAccessToken);

                r.VerifyEqual("**RS256 の鍵の kid で PS256 を名乗る access_token は 401**",
                    ((int)HttpStatusCode.Unauthorized).ToString(), ((int)ng.StatusCode).ToString());

                r.Step("(3) id_token_hint（prompt=none）：元の id_token は認可コードを返し、PS256 を名乗るものは invalid_request");

                AuthZResponse hinted = await client.AuthorizeAsync(
                    SigningKeyPerAlgTests.HintParameters(reg, "state-rt57102-ok", idToken));

                r.Verify("元の id_token（RS256）のヒントは通る", !string.IsNullOrEmpty(hinted.Code),
                    "code あり", string.IsNullOrEmpty(hinted.Code) ? "**なし**（" + (hinted.Get("error") ?? "") + "）" : "あり");

                AuthZResponse rejected = await client.AuthorizeAsync(
                    SigningKeyPerAlgTests.HintParameters(reg, "state-rt57102-ng", forgedIdToken));

                r.Verify("**PS256 を名乗る id_token のヒントでは、認可コードを返さない**", string.IsNullOrEmpty(rejected.Code),
                    "code なし", string.IsNullOrEmpty(rejected.Code) ? "なし" : "**発行された**");

                r.VerifyEqual("error", "invalid_request", rejected.Get("error") ?? "（無し）");

                r.Note("**署名し直す鍵は、この認可サーバの RS256 の鍵そのもの**（構成ファイルの `RsaPfxFilePath`）。"
                    + "**署名は PS256 として正しい**ので、断る理由は、JWK の `alg`（RS256）とヘッダの alg（PS256）の食い違いだけである。");

                r.Done();
            }
        }

        /// <summary>この認可サーバの RS256 の鍵で、ヘッダの alg を PS256 にして署名し直す（kid・typ・payload はそのまま）</summary>
        /// <param name="client">IdPClient（鍵の場所を構成ファイルから読む）</param>
        /// <param name="jwt">元の JWT（RS256）</param>
        /// <returns>JWT（PS256 を名乗る）</returns>
        /// <remarks>
        /// 実装側の JWS クラスは使わず、System.Security.Cryptography だけで組む（`JwsSigner` と同じ方針）。
        /// PS256 は RSASSA-PSS・SHA-256・salt はハッシュの長さ（RFC 7518 §3.5）。
        /// </remarks>
        private static string ResignAsPS256(IdPClient client, string jwt)
        {
            string[] segments = jwt.Split('.');

            Dictionary<string, object> header = new Dictionary<string, object>();

            using (JsonDocument doc = JsonDocument.Parse(Base64Url.Decode(segments[0])))
            {
                foreach (JsonProperty p in doc.RootElement.EnumerateObject())
                {
                    header[p.Name] = (p.Name == "alg") ? (object)"PS256" : p.Value.Clone();
                }
            }

            string signingInput = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(header)) + "." + segments[1];

            using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, "RsaPfxFilePath", "RsaPfxPassword"))
            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                Assert.True(rsa != null, "前提: RsaPfxFilePath から RSA の秘密鍵を取り出せること");

                byte[] signature = rsa.SignData(
                    Encoding.UTF8.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

                return signingInput + "." + Base64Url.Encode(signature);
            }
        }

        /// <summary>id_token_hint を付けた認可要求（prompt=none）</summary>
        /// <param name="reg">ClientRegistration</param>
        /// <param name="state">state</param>
        /// <param name="idTokenHint">id_token_hint</param>
        /// <returns>パラメタ</returns>
        private static Dictionary<string, string> HintParameters(ClientRegistration reg, string state, string idTokenHint)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "prompt", "none" },
                { "id_token_hint", idTokenHint }
            };
        }

        /// <summary>JWK Set の、`alg` がその値の JWK の数</summary>
        /// <param name="jwkSet">JWK Set</param>
        /// <param name="alg">alg</param>
        /// <returns>数</returns>
        private static int CountKeysOf(JsonElement jwkSet, string alg)
        {
            int count = 0;

            foreach (JsonElement k in jwkSet.GetProperty("keys").EnumerateArray())
            {
                if (Jwt.String(k, "alg") == alg)
                {
                    count++;
                }
            }

            return count;
        }

        /// <summary>kid の JWK の `alg`</summary>
        /// <param name="jwkSet">JWK Set</param>
        /// <param name="kid">kid</param>
        /// <returns>alg（無ければ null）</returns>
        private static string AlgOfKid(JsonElement jwkSet, string kid)
        {
            foreach (JsonElement k in jwkSet.GetProperty("keys").EnumerateArray())
            {
                if (Jwt.String(k, "kid") == kid)
                {
                    return Jwt.String(k, "alg");
                }
            }

            return null;
        }
    }
}
