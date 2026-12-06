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
//* クラス名        ：IntrospectionShapeTests
//* クラス日本語名  ：RT-473 照会の応答の exp・iat・nbf は JSON の数値
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/05  玄人 幸道         新規（#473）
//**********************************************************************************

using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-473 トークンの照会（`/introspect`）の応答の `exp`・`iat`・`nbf` は、JSON の数値（RFC 7662 §2.2。#473）。
    /// </summary>
    /// <remarks>
    /// **以前は、トークンのクレームの値（文字列）をそのまま写し、`"exp":"1796393378"` のように文字列で返していた。**
    /// **`JsonResponse.String` は数値も文字列にして返す**ので、型は `KindOf` で見る（QUALITY.md 4 節）。
    /// </remarks>
    public class IntrospectionShapeTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IntrospectionShapeTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-473.1 照会の応答の exp・iat・nbf は JSON の数値で、アクセス トークンの値と同じ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47301_照会の応答のexp_iat_nbfはJSONの数値(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                TestReport r = this.Report("RT-473.1",
                    "トークンの照会（`/introspect`）の応答の `exp`・`iat`・`nbf` は **JSON の数値**で、アクセス トークンの値と同じ",
                    "**`exp`・`iat`・`nbf` は整数の時刻（Integer timestamp）**（RFC 7662 §2.2）。"
                    + "**以前は、トークンのクレームの値をそのまま写し、JSON の文字列で返していた**（RFC 6749 §5.1 の `expires_in` と同じ種類の誤り。#294・#353）。",
                    "RFC 7662 §2.2 / #473");

                r.Target("POST /introspect（client_name=" + KnownClients.MvcSample + "。認可コードのフローで得たアクセス トークン）");

                r.Step("(1) アクセス トークンを得る");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample);

                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: access_token が返ること");

                JsonElement payload = Jwt.Payload(token.AccessToken);

                r.Step("(2) 発行先の資格情報で照会する");

                JsonResponse res = await Flows.IntrospectAsync(client, reg, token.AccessToken, "access_token");

                r.VerifyEqual("active が true", "true", (res.String("active") ?? "なし").ToLower());

                foreach (string name in new[] { "exp", "iat", "nbf" })
                {
                    r.VerifyEqual(name + " の型（JSON の数値）", JsonValueKind.Number.ToString(), res.KindOf(name).ToString());

                    r.VerifyEqual(name + " の値は、アクセス トークンの " + name + " と同じ",
                        Jwt.String(payload, name) ?? "（トークンに無し）", res.String(name) ?? "（応答に無し）");
                }

                r.Done();
            }
        }
    }
}
