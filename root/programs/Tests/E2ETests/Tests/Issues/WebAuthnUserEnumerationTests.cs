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
//* クラス名        ：WebAuthnUserEnumerationTests
//* クラス日本語名  ：RT-570 WebAuthn のサインインの手順 1 は、居ない利用者名にも同じ形の応答を返す
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#570）
//*  2026/12/18  玄人 幸道         手順の文面から、実行のたびに作る利用者名の乱数を外した（TESTCASES.md の差分。#578）
//**********************************************************************************

using System;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-570. WebAuthn のサインインの手順 1（options の要求）は、居ない利用者名にも、資格情報を持たない利用者と同じ形の応答を返す（#570）。
    /// </summary>
    /// <remarks>
    /// **以前は、居ない利用者名に `"<利用者名> is not found."` のエラーを返し**、居る利用者名には options を返したので、
    /// **サインインせずに、利用者が居るかを応答の違いで見分けられた**（パスワードのサインインは、同じ文言にしている。RT-294.5）。
    /// **比べる相手は、資格情報を持たない使い捨ての利用者**（パスキーを持つ利用者が居ることは、資格情報の一覧から分かる。残りとして脅威の一覧に書いた）。
    /// **net48 版は WebAuthn を退役させている**（RT-137.1）ので、net10.0 版だけ。
    /// </remarks>
    public class WebAuthnUserEnumerationTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public WebAuthnUserEnumerationTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-570.1 居ない利用者名にも、資格情報を持たない利用者と同じ形の options を返す</summary>
        /// <param name="targetKey">core</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(CoreOnly))]
        public async Task RT57001_居ない利用者名にも同じ形のoptionsを返す(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_webauthn_");

            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-570.1",
                    "WebAuthn のサインインの手順 1 は、居ない利用者名にも、資格情報を持たない利用者と同じ形の options（challenge と空の allowCredentials）を返す",
                    "**以前は、居ない利用者名に「<利用者名> is not found.」のエラーを返し、利用者が居るかが分かった。**"
                    + "**応答の状態・項目の組・資格情報の一覧が、居る利用者（資格情報なし）と同じで、利用者名を含まないこと。**",
                    "OWASP ASVS 5.0.0 6.3.8 / #570");

                r.Target("POST /Account/Login（submitButtonName=webauthn_signin / SequenceNo=0）");

                r.Step("資格情報を持たない、居る利用者の名前で、options を受け取る");
                JsonElement known = WebAuthnUserEnumerationTests.OptionsOf(
                    await client.WebAuthnAssertionOptionsAsync(user.UserName));

                string unknownName = "e2e_nobody_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                //  **手順の文面に乱数を入れない**（TESTCASES.md に載り、作り直すたびに差分が出る。#578）
                r.Step("居ない利用者の名前（e2e_nobody_<乱数>）で、options を受け取る");
                string unknownJson = Html.FieldValue(
                    await client.WebAuthnAssertionOptionsAsync(unknownName) ?? "", "Fido2Data") ?? "";
                JsonElement unknown = WebAuthnUserEnumerationTests.OptionsOf(unknownJson);

                r.VerifyEqual("居る利用者の応答の status", "ok", WebAuthnUserEnumerationTests.StatusOf(known));
                r.VerifyEqual("居ない利用者の応答の status（以前は error）", "ok", WebAuthnUserEnumerationTests.StatusOf(unknown));
                r.VerifyEqual("応答の項目の組が同じ",
                    WebAuthnUserEnumerationTests.KeysOf(known), WebAuthnUserEnumerationTests.KeysOf(unknown));
                r.VerifyEqual("居る利用者（資格情報なし）の allowCredentials の件数", "0", WebAuthnUserEnumerationTests.AllowCredentialsOf(known).ToString());
                r.VerifyEqual("居ない利用者の allowCredentials の件数", "0", WebAuthnUserEnumerationTests.AllowCredentialsOf(unknown).ToString());
                bool hasChallenge = unknown.ValueKind == JsonValueKind.Object
                    && unknown.TryGetProperty("challenge", out JsonElement c) && !string.IsNullOrEmpty(c.GetString());
                r.Verify("居ない利用者の応答に challenge がある", hasChallenge, "challenge がある", hasChallenge ? "challenge がある" : "challenge が無い");
                bool hasName = unknownJson.IndexOf(unknownName, StringComparison.Ordinal) >= 0;
                r.Verify("居ない利用者の応答に、送った利用者名を含まない", !hasName, "含まない", hasName ? "含む" : "含まない");

                //  **パスキーを持つ利用者が居ることは、資格情報の一覧から分かる**（#570 の残り。脅威の一覧の THR-MPAS-ENUM-2）。
                //  **種の資格情報は、その利用者のサインインで作られる**（`TestCredentials`）ので、先にサインインしておく。
                r.Step("パスキーを持つ利用者でサインインし（種の資格情報を作る）、その名前で options を受け取る（残りの記録）");
                using (IdPClient seeded = await this.SignedInClientAsync(targetKey, TestEnv.WebAuthnUserName(targetKey)))
                {
                }

                r.Observe("パスキーを持つ利用者の allowCredentials の件数",
                    WebAuthnUserEnumerationTests.AllowCredentialsOf(WebAuthnUserEnumerationTests.OptionsOf(
                        await client.WebAuthnAssertionOptionsAsync(TestEnv.WebAuthnUserName(targetKey)))).ToString(),
                    "居ない利用者は 0。件数の違いで、パスキーを持つ利用者が居ることは分かる（#570 の残り）");

                r.Done();
            }
        }

        /// <summary>RT-570.2 引けない利用者名（空・NUL・長すぎる）にも、同じ形の options を返す</summary>
        /// <param name="targetKey">core</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(CoreOnly))]
        public async Task RT57002_引けない利用者名にも同じ形のoptionsを返す(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-570.2",
                    "WebAuthn のサインインの手順 1 は、空・NUL を含む・長すぎる（列の幅 256 を超える）利用者名にも、空の allowCredentials の options を返す",
                    "**DB で引けない利用者名は、引かずに空の一覧にする**（どの利用者名にも一致しない。#331 の `IsSearchable`）。"
                    + "**エラーや 500 で、居ない利用者と別の応答にならないこと。**",
                    "OWASP ASVS 5.0.0 6.3.8 / #570");

                r.Target("POST /Account/Login（submitButtonName=webauthn_signin / SequenceNo=0）");

                //  **NUL は JSON の中だけに入れる**（フォームの値に NUL を入れると、net10.0 は要求そのものを断る。#331）。
                var names = new[]
                {
                    new { Label = "空", Sent = "" },
                    new { Label = "NUL を含む", Sent = "e2e\\u0000nobody" },
                    new { Label = "300 文字", Sent = new string('a', 300) },
                };

                foreach (var n in names)
                {
                    r.Step("利用者名を「" + n.Label + "」にして、options を受け取る");

                    JsonElement o = WebAuthnUserEnumerationTests.OptionsOf(
                        await client.WebAuthnAssertionOptionsAsync(n.Sent));

                    r.VerifyEqual("status（" + n.Label + "）", "ok", WebAuthnUserEnumerationTests.StatusOf(o));
                    r.VerifyEqual("allowCredentials の件数（" + n.Label + "）", "0",
                        WebAuthnUserEnumerationTests.AllowCredentialsOf(o).ToString());
                }

                r.Done();
            }
        }

        /// <summary>応答の画面の options を読む</summary>
        /// <param name="htmlOrJson">応答の HTML か、読み出した options</param>
        /// <returns>options（読めなければ Undefined）</returns>
        private static JsonElement OptionsOf(string htmlOrJson)
        {
            if (string.IsNullOrEmpty(htmlOrJson))
            {
                return default(JsonElement);
            }

            string json = htmlOrJson.TrimStart().StartsWith("{")
                ? htmlOrJson : Html.FieldValue(htmlOrJson, "Fido2Data");

            return string.IsNullOrEmpty(json) ? default(JsonElement) : JsonDocument.Parse(json).RootElement.Clone();
        }

        /// <summary>status（無ければ理由）</summary>
        private static string StatusOf(JsonElement o)
        {
            if (o.ValueKind != JsonValueKind.Object)
            {
                return "(options が無い)";
            }

            if (!o.TryGetProperty("status", out JsonElement st))
            {
                return "(status が無い)";
            }

            return st.GetString()
                + (o.TryGetProperty("errorMessage", out JsonElement em) && !string.IsNullOrEmpty(em.GetString())
                    ? "：" + em.GetString() : "");
        }

        /// <summary>項目の名前の組（並べて、つないだもの）</summary>
        private static string KeysOf(JsonElement o)
        {
            return o.ValueKind != JsonValueKind.Object
                ? "(options が無い)"
                : string.Join(",", o.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal));
        }

        /// <summary>allowCredentials の件数（無ければ -1）</summary>
        private static int AllowCredentialsOf(JsonElement o)
        {
            return o.ValueKind == JsonValueKind.Object
                && o.TryGetProperty("allowCredentials", out JsonElement a) && a.ValueKind == JsonValueKind.Array
                ? a.GetArrayLength() : -1;
        }
    }
}
