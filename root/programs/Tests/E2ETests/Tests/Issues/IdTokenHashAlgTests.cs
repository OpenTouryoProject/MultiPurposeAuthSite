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
//* クラス名        ：IdTokenHashAlgTests
//* クラス日本語名  ：RT-453 id_token の at_hash・c_hash・s_hash を、署名の alg のハッシュで作る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/03  玄人 幸道         新規（#453）
//**********************************************************************************

using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-453 id_token の at_hash・c_hash・s_hash を、署名の alg のハッシュで作る（#453）。
    /// </summary>
    /// <remarks>
    /// **ハッシュは、id_token の JOSE ヘッダの alg のもの**（OIDC Core 1.0 §3.1.3.6・§3.2.2.9・§3.3.2.10。
    /// RS384・PS384・ES384 なら SHA-384、512 なら SHA-512）。
    /// **以前は alg によらず SHA-256** で、登録の `id_token_signed_response_alg` が 384・512 のクライアントでは、
    /// 仕様と違う値だった（OpenTouryo#730 から、Open棟梁 の `IdToken.Verify` も断る）。
    /// **at_hash・c_hash・s_hash は、Hybrid の `code id_token token` で 3 つとも出る**（トークン エンドポイントの id_token には付けない）。
    /// </remarks>
    public class IdTokenHashAlgTests : TargetTestBase
    {
        /// <summary>state（固定）</summary>
        private const string State = "state-rt453";

        /// <summary>測るクライアントと、登録の alg（**RS256 は対照**。値は以前と変わらない）</summary>
        private static readonly KeyValuePair<string, string>[] Clients = new KeyValuePair<string, string>[]
        {
            new KeyValuePair<string, string>(KnownClients.TestClient, "RS256"),
            new KeyValuePair<string, string>(KnownClients.TestClient_8, "RS512"),
            new KeyValuePair<string, string>(KnownClients.TestClient_12, "PS384"),
            new KeyValuePair<string, string>(KnownClients.TestClient_13, "PS512"),
            new KeyValuePair<string, string>(KnownClients.TestClient_9, "ES384"),
            new KeyValuePair<string, string>(KnownClients.TestClient_10, "ES512"),
        };

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdTokenHashAlgTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-453.1 alg が 384・512 の id_token の at_hash・c_hash・s_hash は、その alg のハッシュで作る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT45301_id_tokenのハッシュは署名のalgのハッシュで作る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-453.1",
                    "id_token の at_hash・c_hash・s_hash を、id_token の署名の alg のハッシュ（384 は SHA-384、512 は SHA-512）で作る",
                    "**ハッシュは alg が決める。** **以前は alg によらず SHA-256** で、"
                    + "登録の `id_token_signed_response_alg` が 384・512 のクライアントでは、"
                    + "**仕様と違う値になり、仕様どおりに照合する RP（OpenTouryo#730 の後の Open棟梁 を含む）に断られた。**"
                    + "**RS256 のクライアントは対照**（値は以前と変わらない）。テスト側は、実装の `CreateHash` を使わずに計算する。",
                    "OIDC Core 1.0 §3.1.3.6 / §3.3.2.11 / #453");

                r.Target("client_name=" + string.Join("・", System.Linq.Enumerable.Select(Clients, x => x.Key + "（" + x.Value + "）"))
                    + " / response_type=code id_token token / scope=openid");

                foreach (KeyValuePair<string, string> c in Clients)
                {
                    string alg = c.Value;

                    // **TestClient_8〜_13 は構成ファイルに無い**（test.ps1 -Launch が差し込む）。
                    ClientRegistration reg = (c.Key == KnownClients.TestClient)
                        ? Flows.Registration(client, c.Key) : Flows.InjectedRegistration(client, c.Key);

                    r.Step(alg + "：同意を通し、GET /authorize に response_type=code id_token token を prompt=none で送る");

                    await Flows.EnsureConsentAsync(client, reg, "openid");

                    AuthZResponse res = await client.AuthorizeAsync(new Dictionary<string, string>()
                    {
                        { "response_type", "code id_token token" },
                        { "client_id", reg.ClientId },
                        { "scope", "openid" },
                        { "redirect_uri", reg.RedirectUriToken },
                        { "state", State },
                        { "nonce", "nonce-rt453" },
                        { "prompt", "none" }
                    });

                    string idToken = res.Get("id_token");
                    string accessToken = res.Get("access_token");

                    Assert.False(string.IsNullOrEmpty(idToken) || string.IsNullOrEmpty(accessToken)
                        || string.IsNullOrEmpty(res.Code),
                        "前提: code・id_token・access_token が返ること（" + alg + "）：" + res.ToString());

                    r.VerifyEqual(alg + "：id_token の alg が登録の値",
                        alg, Jwt.String(Jwt.Header(idToken), "alg") ?? "（無し）");

                    JsonElement payload = Jwt.Payload(idToken);

                    r.VerifyEqual("**" + alg + "：at_hash が、access_token の " + alg + " のハッシュの左半分と一致する**",
                        Jwt.HalfHash(accessToken, alg), Jwt.String(payload, "at_hash") ?? "（at_hash なし）");

                    r.VerifyEqual("**" + alg + "：c_hash が、code の " + alg + " のハッシュの左半分と一致する**",
                        Jwt.HalfHash(res.Code, alg), Jwt.String(payload, "c_hash") ?? "（c_hash なし）");

                    r.VerifyEqual(alg + "：s_hash が、state の " + alg + " のハッシュの左半分と一致する",
                        Jwt.HalfHash(State, alg), Jwt.String(payload, "s_hash") ?? "（s_hash なし）");
                }

                r.Note("**以前の値（SHA-256 の左半分）は、384・512 では長さも違う**（16 バイト → 24・32 バイト）。"
                    + "**対照の RS256 は、以前と同じ値**である。");

                r.Done();
            }
        }
    }
}
