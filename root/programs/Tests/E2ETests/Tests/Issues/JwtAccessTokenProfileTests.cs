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
//* クラス名        ：JwtAccessTokenProfileTests
//* クラス日本語名  ：RT-588 JWT のアクセス トークンの形（RFC 9068）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/20  玄人 幸道         新規（#588）
//**********************************************************************************

using System;
using System.Collections.Generic;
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
    /// RT-588. JWT のアクセス トークンの形と、資源の側の確かめ（RFC 9068 §2.1・§2.2・§4）を、要求の一覧（`ANALYSIS-IdP.requirement.md`）の行に照らして測る（#588）。
    /// </summary>
    /// <remarks>
    /// **`client_id` と `scope` は RT-584.1、`typ` は RT-302.1・RT-486.6、署名と `alg=none` は TC-6.4、鍵の `alg` は RT-571.2、エラーの形は RT-196.6 が測る。**
    /// ここでは、それらが測っていない残り（必須のクレームの `iss`・`exp`・`aud`・`sub`・`iat`・`jti`、資源の側の `iss` と `exp` の確かめ）を測る。
    /// **`aud` は client_id を入れる設計**（#288。RFC 9068 §3・§4 の資源の識別子とは読まない。要求の一覧で「測らない」）なので、在ることだけを確かめ、値は観測にする。
    /// </remarks>
    public class JwtAccessTokenProfileTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public JwtAccessTokenProfileTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-588.1 アクセス トークン（認可コード・更新・client_credentials・Implicit）に、RFC 9068 の必須のクレームが入り、ヘッダは署名した at+jwt</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT58801_アクセストークンにRFC9068の必須のクレームが入る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-588.1",
                    "アクセス トークン（認可コード・更新・client_credentials・Implicit）は、ヘッダの alg が none でない署名で typ が at+jwt、ペイロードに iss（この認可サーバの issuer）・exp・aud・sub・iat・jti が入る",
                    "**RFC 9068 §2.1 は署名を MUST・alg=none を MUST NOT、typ に at+jwt を MUST、§2.2 は iss・exp・aud・sub・client_id・iat・jti を REQUIRED とする。**"
                    + "client_id は RT-584.1 が測るので、ここでは残りを測る。"
                    + "**トークンを作る経路は 2 つ**（クレームから作る：Implicit・client_credentials、預けた payload から作る：認可コード・更新）なので、両方で測る。"
                    + "**aud は client_id を入れる設計**（#288）なので、在ることだけを確かめ、値は観測にする。",
                    "RFC 9068 §2.1 / RFC 9068 §2.2 / REQ-RFC9068-2.1-1 / REQ-RFC9068-2.2-1 / #588");

                string issuer = await client.IssuerAsync();
                Assert.False(string.IsNullOrEmpty(issuer), "前提: Discovery から issuer を引けること");

                ClientRegistration code = Flows.Registration(client, KnownClients.MvcSample);
                ClientRegistration implicitReg = Flows.Registration(client, KnownClients.TestClient);
                ClientRegistration m2m = Flows.InjectedRegistration(client, KnownClients.TestClient_36);

                r.Target("client_name=" + KnownClients.MvcSample + "（認可コード・更新）/ " + KnownClients.TestClient + "（Implicit）/ " + KnownClients.TestClient_36 + "（client_credentials）");

                List<string> jtis = new List<string>();

                r.Step("(1) 認可コード フローでトークンを取る（scope=openid email）");
                JsonResponse first = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample, "openid email");
                Assert.False(string.IsNullOrEmpty(first.AccessToken), "前提: 認可コードでトークンを取れること（error=" + first.Error + "）");
                JwtAccessTokenProfileTests.VerifyProfile(r, "認可コード", first.AccessToken, issuer, jtis);

                r.Step("(2) refresh_token で更新する");
                JsonResponse second = await Flows.RefreshAsync(client, code, first.RefreshToken);
                Assert.False(string.IsNullOrEmpty(second.AccessToken), "前提: 更新できること（error=" + second.Error + "）");
                JwtAccessTokenProfileTests.VerifyProfile(r, "更新", second.AccessToken, issuer, jtis);

                r.Step("(3) client_credentials でトークンを取る（scope=profile）");
                JsonResponse cc = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "client_credentials" },
                    { "scope", "profile" },
                    { "client_id", m2m.ClientId },
                    { "client_secret", m2m.ClientSecret }
                });
                Assert.False(string.IsNullOrEmpty(cc.AccessToken), "前提: client_credentials でトークンを取れること（error=" + cc.Error + "）");
                JwtAccessTokenProfileTests.VerifyProfile(r, "client_credentials", cc.AccessToken, issuer, jtis);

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
                Assert.False(string.IsNullOrEmpty(accessToken), "前提: access_token が返ること（" + res.ToString() + "）");
                JwtAccessTokenProfileTests.VerifyProfile(r, "Implicit", accessToken, issuer, jtis);

                r.Verify("**jti は、4 つのトークンですべて違う**（RFC 7519 §4.1.7 の一意な識別子）",
                    new HashSet<string>(jtis, StringComparer.Ordinal).Count == jtis.Count,
                    "4 つとも違う", jtis.Count + " 個のうち、違う値は " + new HashSet<string>(jtis, StringComparer.Ordinal).Count + " 個");

                r.Done();
            }
        }

        /// <summary>RT-588.2 資源の口（/userinfo）は、この認可サーバの鍵で署名していても、iss の違うトークンと、期限の過ぎたトークンを断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT58802_資源の口はissの違うトークンと期限の過ぎたトークンを断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-588.2",
                    "資源の口（/userinfo）は、この認可サーバの RS256 の鍵で署名し直した access_token のうち、中身がそのままのものは通し、iss を変えたものと、exp を過去にしたものは 401 と error=\"invalid_token\" で断る。ほかの鍵で署名したもの（ヘッダの kid はこの認可サーバの鍵のまま）も断る",
                    "**RFC 9068 §4 は、資源サーバに、認可サーバの鍵で署名を確かめ、issuer と iss の完全な一致、今が exp より前であることを確かめ、どれかに失敗したら invalid_token で断ることを求める**（MUST）。"
                    + "**署名が正しくても、中身で断ることを測る**ので、この認可サーバの鍵（同梱のテスト用の鍵）で署名し直す。"
                    + "**中身を変えずに署名し直したものが通ることを対照にする**（断る理由が、署名ではなく中身であることを確かめる）。",
                    "RFC 9068 §4 / RFC 6750 §3.1 / REQ-RFC9068-4-3 / REQ-RFC9068-4-7 / REQ-RFC9068-4-8 / #588");

                r.Target("GET /userinfo / client_name=" + KnownClients.MvcSample
                    + " / 署名し直す鍵は構成ファイルの RsaPfxFilePath（この認可サーバの RS256 の鍵。ヘッダの kid・typ はそのまま）。"
                    + "ほかの鍵は SpRp_RsaPfxFilePath（テスト用の RP の RS256 の鍵）");

                r.Step("(1) 認可コード フローで access_token を取る（scope=openid email）");
                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample, "openid email");
                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: トークンを取れること（error=" + token.Error + "）");
                Assert.True(Jwt.String(Jwt.Header(token.AccessToken), "alg") == "RS256",
                    "前提: access_token の alg が RS256 であること（署名し直す鍵が RS256 のため）");

                r.Step("(2) 中身を変えずに署名し直したものを送る（対照）");
                JsonResponse same = await client.UserInfoAsync(
                    JwtAccessTokenProfileTests.ResignRS256(client, token.AccessToken, payload => { }, false));
                r.VerifyEqual("**中身がそのままなら通る**（署名し直した鍵を、資源の口が受ける）", "200", ((int)same.StatusCode).ToString());

                r.Step("(3) iss を別の値にして署名し直したものを送る");
                JsonResponse otherIss = await client.UserInfoAsync(
                    JwtAccessTokenProfileTests.ResignRS256(client, token.AccessToken,
                        payload => payload["iss"] = "https://other-issuer.example.com", false));
                JwtAccessTokenProfileTests.VerifyInvalidToken(r, "iss の違うトークン", otherIss);

                r.Step("(4) exp を過去（2 分前。iat は 10 分前）にして署名し直したものを送る");
                long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                JsonResponse expired = await client.UserInfoAsync(
                    JwtAccessTokenProfileTests.ResignRS256(client, token.AccessToken, payload =>
                    {
                        payload["exp"] = now - 120;
                        payload["iat"] = now - 600;

                        if (payload.ContainsKey("nbf"))
                        {
                            payload["nbf"] = now - 600;
                        }
                    }, false));
                JwtAccessTokenProfileTests.VerifyInvalidToken(r, "期限の過ぎたトークン", expired);

                r.Step("(5) 中身を変えずに、ほかの鍵（テスト用の RP の RS256 の鍵）で署名したものを送る（ヘッダの kid はこの認可サーバの鍵のまま）");
                JsonResponse otherKey = await client.UserInfoAsync(
                    JwtAccessTokenProfileTests.ResignRS256(client, token.AccessToken, payload => { }, true));
                JwtAccessTokenProfileTests.VerifyInvalidToken(r, "ほかの鍵で署名したトークン", otherKey);

                r.Note("**署名し直す鍵は、この認可サーバの RS256 の鍵そのもの**（構成ファイルの `RsaPfxFilePath`。RT-571.2 と同じ）。"
                    + "**署名は正しい**ので、(3)・(4) を断る理由は、`iss` と `exp` の確かめだけである。"
                    + "(5) は、署名の形は正しいが、この認可サーバの鍵ではない（RFC 9068 §4：資源サーバは認可サーバの鍵を使う）。");

                r.Done();
            }
        }

        /// <summary>アクセス トークンのヘッダと、RFC 9068 §2.2 の必須のクレーム（client_id のほか）を確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">経路の名前</param>
        /// <param name="accessToken">アクセス トークン</param>
        /// <param name="issuer">この認可サーバの issuer</param>
        /// <param name="jtis">jti を集める一覧</param>
        private static void VerifyProfile(TestReport r, string label, string accessToken, string issuer, List<string> jtis)
        {
            JsonElement header = Jwt.Header(accessToken);
            JsonElement payload = Jwt.Payload(accessToken);
            string alg = Jwt.String(header, "alg");

            r.Verify("[" + label + "] **ヘッダの alg は none でない**（RFC 9068 §2.1）",
                !string.IsNullOrEmpty(alg) && !string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase),
                "none でない alg", alg ?? "（無し）");
            r.Verify("[" + label + "] **署名が在る**（3 つ目の区切りが空でない）",
                accessToken.Split('.').Length == 3 && accessToken.Split('.')[2].Length > 0,
                "署名あり", accessToken.Split('.').Length == 3 && accessToken.Split('.')[2].Length > 0 ? "署名あり" : "**署名なし**");
            r.VerifyEqual("[" + label + "] **typ は at+jwt**（RFC 9068 §2.1）", "at+jwt", Jwt.String(header, "typ") ?? "（無し）");

            r.VerifyEqual("[" + label + "] **iss は、この認可サーバの issuer**", issuer, Jwt.String(payload, "iss") ?? "（無し）");

            JsonValueKind expKind = Jwt.KindOf(payload, "exp");
            JsonValueKind iatKind = Jwt.KindOf(payload, "iat");
            r.Verify("[" + label + "] **exp と iat が数で在り、exp は iat より後**",
                expKind == JsonValueKind.Number && iatKind == JsonValueKind.Number
                    && payload.GetProperty("exp").GetInt64() > payload.GetProperty("iat").GetInt64(),
                "数で、exp > iat",
                "exp = " + (expKind == JsonValueKind.Number ? payload.GetProperty("exp").GetRawText() : expKind.ToString())
                + " / iat = " + (iatKind == JsonValueKind.Number ? payload.GetProperty("iat").GetRawText() : iatKind.ToString()));

            //  **aud は文字列か配列**（RFC 7519 §4.1.3）。
            List<string> aud = (Jwt.KindOf(payload, "aud") == JsonValueKind.String)
                ? new List<string>() { Jwt.String(payload, "aud") } : Jwt.Strings(payload, "aud");
            aud.RemoveAll(string.IsNullOrEmpty);
            r.Verify("[" + label + "] **aud が在る**", aud.Count > 0, "1 つ以上", aud.Count + " 個");
            r.Observe("[" + label + "] aud の値（client_id を入れる設計。#288）", string.Join(" ", aud));

            string sub = Jwt.String(payload, "sub");
            r.Verify("[" + label + "] **sub が在る**", !string.IsNullOrEmpty(sub), "空でない文字列", string.IsNullOrEmpty(sub) ? "**無し**" : "あり");

            string jti = Jwt.String(payload, "jti");
            r.Verify("[" + label + "] **jti が在る**", !string.IsNullOrEmpty(jti), "空でない文字列", string.IsNullOrEmpty(jti) ? "**無し**" : "あり");

            jtis.Add(jti ?? "");
        }

        /// <summary>無効なトークンへの /userinfo の応答（401 と error="invalid_token"）を確かめる（RFC 6750 §3.1）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">何のトークンか</param>
        /// <param name="res">応答</param>
        private static void VerifyInvalidToken(TestReport r, string label, JsonResponse res)
        {
            r.VerifyEqual("**" + label + "は 401**", "401", ((int)res.StatusCode).ToString());

            string challenge = res.Header("WWW-Authenticate");

            r.Verify("**" + label + "は、WWW-Authenticate に error=\"invalid_token\"**",
                challenge != null && challenge.Contains("error=\"invalid_token\""),
                "error=\"invalid_token\"", challenge ?? "（無し）");
        }

        /// <summary>RS256 の鍵で、ペイロードを書き換えて署名し直す（ヘッダはそのまま）</summary>
        /// <param name="client">IdPClient（鍵の場所を構成ファイルから読む）</param>
        /// <param name="jwt">元の JWT（RS256）</param>
        /// <param name="edit">ペイロードを書き換える処理</param>
        /// <param name="otherKey">true ならテスト用の RP の鍵（SpRp_RsaPfxFilePath）、false ならこの認可サーバの鍵（RsaPfxFilePath）</param>
        /// <returns>JWT</returns>
        /// <remarks>
        /// 実装側の JWS クラスは使わず、System.Security.Cryptography だけで組む（`JwsSigner` と同じ方針）。
        /// ヘッダは元のバイト列のまま使う（kid・typ・alg を変えない）。
        /// </remarks>
        private static string ResignRS256(IdPClient client, string jwt, Action<Dictionary<string, object>> edit, bool otherKey)
        {
            string[] segments = jwt.Split('.');

            Dictionary<string, object> payload = new Dictionary<string, object>();

            using (JsonDocument doc = JsonDocument.Parse(Base64Url.Decode(segments[1])))
            {
                foreach (JsonProperty p in doc.RootElement.EnumerateObject())
                {
                    payload[p.Name] = p.Value.Clone();
                }
            }

            edit(payload);

            string signingInput = segments[0] + "." + Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(payload));

            string pathKey = otherKey ? "SpRp_RsaPfxFilePath" : "RsaPfxFilePath";
            string passwordKey = otherKey ? "SpRp_RsaPfxPassword" : "RsaPfxPassword";

            using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, pathKey, passwordKey))
            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                Assert.True(rsa != null, "前提: " + pathKey + " から RSA の秘密鍵を取り出せること");

                byte[] signature = rsa.SignData(
                    Encoding.UTF8.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

                return signingInput + "." + Base64Url.Encode(signature);
            }
        }
    }
}
