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
//* クラス日本語名  ：RT-473・RT-590 照会の応答の形（exp・iat・nbf は JSON の数値、RFC 7662 に無い名前を返さない）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/05  玄人 幸道         新規（#473）
//*  2026/12/20  玄人 幸道         RT-590.1（照会の応答に nonce を返さない）を足した（#590）
//**********************************************************************************

using System.Collections.Generic;
using System.Linq;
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

        /// <summary>RT-590.1 照会の応答に、RFC 7662 に無い nonce を返さない（access_token・refresh_token）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **以前は、トークンの検証で積んだ `urn:oauth:claim:` のクレームを全部写していた**ので、OIDC の認可要求の `nonce` を、照会の応答でも返していた（#590）。
        /// **写す名前を RFC 7662 §2.2 の一覧に限った**ので、ほかの項目（`iss`・`aud`・`exp`・`scope`・`client_id` など）は残ることも確かめる。
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59001_照会の応答にnonceを返さない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                TestReport r = this.Report("RT-590.1",
                    "トークンの照会（`/introspect`）の応答に、RFC 7662 に無い `nonce` を返さない（access_token・refresh_token）",
                    "**照会の応答の項目は RFC 7662 §2.2 が決める**（`nonce` は無い。OIDC の認可要求の値で、照会で返すものではない）。"
                    + "**以前は、検証で積んだクレームを全部写し、`nonce` を返していた。** **写す名前を一覧に限っても、ほかの項目は残る。**",
                    "RFC 7662 §2.2 / #590");

                r.Target("POST /introspect（client_name=" + KnownClients.MvcSample + "。nonce を付けた認可コードのフローで得たトークン）");

                r.Step("(1) nonce を付けた認可コードのフローで、access_token と refresh_token を得る");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(
                    client, KnownClients.MvcSample, "openid email", "nonce-590");

                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: access_token が返ること");
                Assert.False(string.IsNullOrEmpty(token.RefreshToken), "前提: refresh_token が返ること");

                //  **トークンが nonce を持っていなければ、測る前提が無い**（照会の応答に出る元が無い）。
                Assert.True(Jwt.String(Jwt.Payload(token.AccessToken), "nonce") == "nonce-590",
                    "前提: access_token に、認可要求の nonce が入っていること");

                foreach (string hint in new[] { "access_token", "refresh_token" })
                {
                    r.Step("(2) 発行先の資格情報で、" + hint + " を照会する");

                    JsonResponse res = await Flows.IntrospectAsync(
                        client, reg, hint == "access_token" ? token.AccessToken : token.RefreshToken, hint);

                    r.VerifyEqual(hint + " : active が true", "true", (res.String("active") ?? "なし").ToLower());

                    r.Verify(hint + " : nonce が無い（以前は返った）",
                        res.KindOf("nonce") == JsonValueKind.Undefined,
                        "nonce が無い", res.KindOf("nonce") == JsonValueKind.Undefined ? "nonce が無い" : "**nonce = " + res.String("nonce") + "**");

                    //  **一覧に限っても、今まで返していた項目は残る**（refresh_token には exp・iat・nbf・jti・token_type を付けない。#200・#218・#556）。
                    List<string> expected = hint == "access_token"
                        ? new List<string>() { "iss", "aud", "exp", "iat", "nbf", "jti", "token_type", "scope", "scopes", "client_id" }
                        : new List<string>() { "iss", "aud", "scope", "scopes", "client_id" };

                    List<string> missing = expected.Where(n => res.KindOf(n) == JsonValueKind.Undefined).ToList();

                    r.Verify(hint + " : 今まで返していた項目が残る（" + string.Join("・", expected) + "）",
                        missing.Count == 0, "すべて在る", missing.Count == 0 ? "すべて在る" : "**無い：" + string.Join("・", missing) + "**");

                    r.Observe(hint + " : 返った項目", res.ToString());
                }

                r.Done();
            }
        }
    }
}
