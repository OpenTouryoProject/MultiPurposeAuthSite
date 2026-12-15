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
//* クラス名        ：JwtBearerSubjectTests
//* クラス日本語名  ：RT-553 JWT Bearer のグラントの assertion の sub
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#553）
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
    /// RT-553. JWT Bearer のグラント（RFC 7523 §2.1）の assertion の sub。
    ///
    /// **MPAS は、このグラントをクライアント自身の資格として扱う**（出すトークンの sub はクライアント）。
    /// **以前は assertion の sub を何とも照らさず、どんな値でもトークンを出した**（#553）。
    /// sub は client_id（= iss）だけを受ける（RFC 7523 §3 の 2.B・RFC 8725 §3.8）。
    /// </summary>
    public class JwtBearerSubjectTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public JwtBearerSubjectTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>assertion を示してトークンを要求する</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="assertion">assertion</param>
        /// <returns>JsonResponse</returns>
        private static Task<JsonResponse> RequestAsync(IdPClient client, string assertion)
        {
            return client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", JwtBearerAssertion.GrantType },
                { "assertion", assertion }
            });
        }

        /// <summary>RT-553.1 client_id でない sub の assertion を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT553_01_clientidでないsubのassertionを断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-553.1",
                    "**JWT Bearer のグラントの assertion の sub が client_id（= iss）でなければ、`invalid_grant` で断る**",
                    "**以前は sub を何とも照らさず、`someone-else`・`admin` のような値でもトークンを出した。** "
                    + "受け手は、sub が正しい主体に当たることを確かめ、当たらなければ断る。"
                    + "MPAS はこのグラントをクライアント自身の資格として扱うので、主体はクライアント（sub = client_id）だけである。"
                    + "**署名・iss・aud は正しい**ので、ほかの確かめでは断られない（同じ組で sub = client_id なら通ることを先に確かめる）。",
                    "RFC 8725 §3.8 / RFC 7523 §3 / RFC 7523 §3.1 / #553");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("client_name=" + KnownClients.TestClient + " / POST /token（grant_type=jwt-bearer）");

                r.Step("(1) sub = client_id の assertion（対照）");

                JsonResponse baseline = await RequestAsync(client, JwtBearerAssertion.Create(client, reg.ClientId));

                r.Verify("sub = client_id ならトークンを出す", !string.IsNullOrEmpty(baseline.AccessToken),
                    "access_token あり",
                    baseline.AccessToken != null ? "あり（値は伏せる）"
                                                 : "なし（error=" + (baseline.Error ?? "なし") + "）");

                //  **大文字小文字だけ違う値も断る**（client_id は大文字小文字を区別する。RFC 6749 §2.2）。
                List<string> subs = new List<string>() { "someone-else", "admin" };
                string upper = reg.ClientId.ToUpperInvariant();
                if (upper != reg.ClientId)
                {
                    subs.Add(upper);
                }

                int n = 2;
                foreach (string sub in subs)
                {
                    r.Step("(" + n++ + ") sub = " + sub + " の assertion");

                    JsonResponse token = await RequestAsync(client, JwtBearerAssertion.Create(client, reg.ClientId,
                        new Dictionary<string, object>() { { "sub", sub } }));

                    r.Verify("sub = " + sub + " ではトークンを出さない", string.IsNullOrEmpty(token.AccessToken),
                        "access_token なし",
                        token.AccessToken == null ? "なし" : "**あり**（sub=" + (Jwt.String(Jwt.Payload(token.AccessToken), "sub") ?? "なし") + "）");

                    r.VerifyEqual("sub = " + sub + " の error", "invalid_grant", token.Error ?? "なし");
                }

                r.Done();
            }
        }

        /// <summary>RT-553.2 sub の無い assertion を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT553_02_subの無いassertionを断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-553.2",
                    "**JWT Bearer のグラントの assertion に sub が無ければ、トークンを出さない**",
                    "sub は必須（RFC 7523 §3 の 2 の MUST）。在ることは Open棟梁 の部品が見る。"
                    + "**sub を照らす確かめ（#553）を足しても、無い sub で通らない**ことを確かめる。",
                    "RFC 7523 §3 / #553");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("client_name=" + KnownClients.TestClient + " / POST /token（grant_type=jwt-bearer）");
                r.Step("sub を除いた assertion を送る（署名・iss・aud は正しい）");

                JsonResponse token = await RequestAsync(client, JwtBearerAssertion.Create(client, reg.ClientId,
                    new Dictionary<string, object>() { { "sub", null } }));

                r.Verify("トークンを出さない", string.IsNullOrEmpty(token.AccessToken),
                    "access_token なし", token.AccessToken == null ? "なし" : "**あり**");

                r.Observe("error", token.Error ?? "なし",
                    "RFC 7523 §3.1 は invalid_grant とする。在ることは Open棟梁 の部品が見る（#553 では変えていない）。");

                r.Done();
            }
        }
    }
}
