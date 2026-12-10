//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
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
//* クラス名        ：AuthorizationCodeSizeTests
//* クラス日本語名  ：RT-514 長い要求の認可コード・refresh_token（ストアの方言によらない）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#514）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-514. **要求の値（`nonce`）が長くても、ストアの方言によらず、認可コードを出し、トークンに引き換え、refresh_token で更新できる**。
    /// </summary>
    /// <remarks>
    /// **以前は、Oracle・PostgreSQL のストアだけ、認可コードの中身が 2000 文字を超えると、認可コードを作るところで 500 になっていた**
    /// （`AuthenticationCodeDictionary.Value` の列が 2000 文字。SQL Server は `nvarchar(max)`。#514。#513 と同じ型）。
    /// **`RefreshTokenDictionary.Value` も同じ幅だった**ので、あわせて広げた（Oracle は NCLOB、PostgreSQL は text）。
    ///
    /// - **方言の差は、`-UserStoreType` を替えて同じテストを回して測る**（`mem` の通しでは、直す前も通る）
    /// - **4500 文字は、Oracle の型を指定しないパラメタの境目（4000 文字）を超える長さ**
    /// - **要求は PAR に預ける**（クエリでは URL の長さの上限に先に当たる）
    /// </remarks>
    public class AuthorizationCodeSizeTests : TargetTestBase
    {
        /// <summary>RFC 7636 附録 B の code_verifier</summary>
        private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>RFC 7636 附録 B の code_challenge（S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AuthorizationCodeSizeTests(ITestOutputHelper output) : base(output) { }

        #region RT-514.1

        /// <summary>RT-514.1 nonce が長い要求にも、認可コードを出し、引き換えと更新ができる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT51401_nonceが長い要求にも認可コードを出し引き換えと更新ができる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-514.1",
                    "**`nonce` が 2100 文字・4500 文字の要求（PAR に預ける）にも、認可コードを出し、`code_verifier` で引き換えると ID トークンの `nonce` が同じ値で、refresh_token で更新できる**",
                    "**ストアの方言によらず、同じ要求を同じに扱う。** **以前は Oracle・PostgreSQL のストアだけ、認可コードの中身が 2000 文字を超えると、認可コードを作るところで 500 になっていた**"
                    + "（`AuthenticationCodeDictionary.Value` の列の幅。#514）。**ID トークンの `nonce` は、認可要求の値をそのまま入れる**（OIDC Core 1.0 §3.1.3.6）。",
                    "OIDC Core 1.0 §3.1.3.6 / RFC 6749 §6 / #514");

                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);

                r.Target("POST /par（" + KnownClients.AuthenticationDeviceWeb + "。client_id だけ）→ GET /authorize → POST /token（authorization_code・refresh_token）");

                int n = 1;

                foreach (int length in new int[] { 2100, 4500 })
                {
                    string nonce = new string('n', length);

                    r.Step("(" + (n++) + ") nonce が " + length + " 文字の要求");

                    AuthZResponse authz = await Flows.AuthorizeCodeViaParAsync(
                        client, pub, scope: "openid", state: "state-rt5141", nonce: nonce,
                        redirectUri: pub.RedirectUri,
                        extra: new Dictionary<string, string>()
                        {
                            { "code_challenge", AuthorizationCodeSizeTests.Challenge },
                            { "code_challenge_method", "S256" }
                        });

                    r.Verify(length + " 文字 : 認可コードが返る", !string.IsNullOrEmpty(authz.Code),
                        "返る", string.IsNullOrEmpty(authz.Code) ? "**返らない**（" + authz.ToString() + "）" : "返る");

                    Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが取得できること（" + authz.ToString() + "）");

                    JsonResponse token = await client.TokenAsync(new Dictionary<string, string>()
                    {
                        { "grant_type", "authorization_code" },
                        { "code", authz.Code },
                        { "client_id", pub.ClientId },
                        { "code_verifier", AuthorizationCodeSizeTests.Verifier },
                        { "redirect_uri", pub.RedirectUri }
                    });

                    r.VerifyEqual(length + " 文字 : 引き換え : HTTP 200", "200", ((int)token.StatusCode).ToString());

                    string idNonce = string.IsNullOrEmpty(token.IdToken) ? null : Jwt.String(Jwt.Payload(token.IdToken), "nonce");

                    r.Verify(length + " 文字 : ID トークンの nonce が同じ値", idNonce == nonce,
                        length + " 文字の同じ値", idNonce == null ? "（無い）" : idNonce.Length + " 文字" + (idNonce == nonce ? "の同じ値" : "（**違う値**）"));

                    r.Verify(length + " 文字 : refresh_token が返る", !string.IsNullOrEmpty(token.RefreshToken),
                        "返る", string.IsNullOrEmpty(token.RefreshToken) ? "**返らない**" : "返る（値は伏せる）");

                    Assert.False(string.IsNullOrEmpty(token.RefreshToken), "前提: refresh_token が返ること");

                    JsonResponse refreshed = await client.TokenAsync(new Dictionary<string, string>()
                    {
                        { "grant_type", "refresh_token" },
                        { "refresh_token", token.RefreshToken },
                        { "client_id", pub.ClientId }
                    });

                    r.VerifyEqual(length + " 文字 : 更新 : HTTP 200", "200", ((int)refreshed.StatusCode).ToString());
                }

                r.Done();
            }
        }

        #endregion
    }
}
