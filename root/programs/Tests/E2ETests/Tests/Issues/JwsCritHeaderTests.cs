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
//* クラス名        ：JwsCritHeaderTests
//* クラス日本語名  ：RT-577.2 ヘッダに理解しない crit の在る JWS（client_assertion）は断る（RFC 7515 §4.1.11）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規（OpenTouryo#813 への追随。#577）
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
    /// RT-577.2. **ヘッダに、理解しない拡張を挙げた `crit` の在る JWS は、署名が合っていても断る**（RFC 7515 §4.1.11・RFC 8725 §2.3）。
    /// </summary>
    /// <remarks>
    /// **RFC 7515 §4.1.11**：受け手が `crit` に挙げられた拡張を理解しない・処理しないなら、その JWS は無効（MUST）。
    /// **判定は Open棟梁 の部品の JWS の検証に在る**（OpenTouryo#813。#573 の追随では測っていなかった）。脅威の一覧の THR-RFC8725-2.3-2。
    ///
    /// - **口は `/revoke`**（`token` は無効な値。認証が通れば 200 を返し、状態を変えない。`RT-472.*` と同じ）。クライアントは `TestClient_24`（normal・`private_key_jwt`（RS256））
    /// - **対照**として、`crit` の無い同じ形の JWT が通ることも測る（署名の鍵・クレームは正しい）
    /// - **測っていない口**：Request Object・CIBA の要求・JWT Bearer のグラントの `assertion`・DPoP の証明（判定は同じ部品の JWS の検証を通る）
    /// </remarks>
    public class JwsCritHeaderTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public JwsCritHeaderTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-577.2 理解しない crit の在る client_assertion は断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT57702_理解しないcritの在るclient_assertionは断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-577.2",
                    "**ヘッダの `crit` に、理解しない拡張を挙げた client_assertion は、署名が合っていても `invalid_client` で断る。`crit` の無い同じ形の JWT は通る**",
                    "**RFC 7515 §4.1.11 は、受け手が `crit` に挙げた拡張を理解しないなら、その JWS を無効とする（MUST）。**"
                    + "**判定は Open棟梁 の部品の JWS の検証に在る**（OpenTouryo#813。以前は `crit` を見ずに受けていた）。",
                    "RFC 7515 §4.1.11 / RFC 8725 §2.3 / #577");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /revoke（client_name=" + KnownClients.TestClient_24 + "。normal。private_key_jwt（RS256））");

                r.Step("(1) ヘッダに crit（理解しない拡張 urn:mpas:e2e:unknown）を入れた client_assertion で /revoke を呼ぶ");

                JsonResponse withCrit = await ClientAssertionReplayTests.RevokeAsync(client,
                    JwsSigner.SignRS256WithHeader(client, JwsCritHeaderTests.Claims(reg.ClientId, issuer),
                        new Dictionary<string, object>()
                        {
                            { "crit", new string[] { "urn:mpas:e2e:unknown" } },
                            { "urn:mpas:e2e:unknown", true }
                        }));

                r.VerifyEqual("HTTP 401 ＋ invalid_client", "401 invalid_client",
                    ((int)withCrit.StatusCode).ToString() + " " + (withCrit.Error ?? "（無し）"));

                r.Step("(2) 対照：crit の無い同じ形の client_assertion で /revoke を呼ぶ");

                JsonResponse withoutCrit = await ClientAssertionReplayTests.RevokeAsync(client,
                    JwsSigner.SignRS256WithHeader(client, JwsCritHeaderTests.Claims(reg.ClientId, issuer),
                        new Dictionary<string, object>()));

                r.VerifyEqual("認証が通る（HTTP 200）", "200", ((int)withoutCrit.StatusCode).ToString());

                r.Done();
            }
        }

        /// <summary>client_assertion のクレーム（`jti` は毎回新しく作る。RT-472）</summary>
        /// <param name="clientId">client_id</param>
        /// <param name="aud">aud（issuer）</param>
        /// <returns>クレーム</returns>
        private static Dictionary<string, object> Claims(string clientId, string aud)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            return new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", aud },
                { "jti", Guid.NewGuid().ToString("N") },
                { "iat", now },
                { "exp", now + 300 }
            };
        }
    }
}
