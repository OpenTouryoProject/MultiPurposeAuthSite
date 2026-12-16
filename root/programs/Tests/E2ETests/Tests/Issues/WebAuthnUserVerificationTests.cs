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
//* クラス名        ：WebAuthnUserVerificationTests
//* クラス日本語名  ：RT-561 WebAuthn の利用者の確認（userVerification）は、サーバが決める
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#561）
//**********************************************************************************

using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-561. WebAuthn のサインインと登録の利用者の確認（userVerification）を、要求（ブラウザ）の値ではなく、サーバが required に決める（#561）。
    /// </summary>
    /// <remarks>
    /// **以前は、要求の `userVerification` をそのまま options に使い**、`discouraged` を送れば、
    /// **利用者の確認（PIN・生体）の無い assertion でサインインできた**（パスキーのサインインは 2FA を通らないので、認証器を持つことだけの 1 要素）。
    /// **測るのは options を組み立てる段**（HttpClient では認証器を動かせない。RT-137 の remarks）。
    /// **required の options で UV の無い assertion を断ることは、単体テスト `WebAuthnAssertionTests` で測る。**
    /// **net48 版は WebAuthn を退役させている**（RT-137.1）ので、net10.0 版だけ。
    /// </remarks>
    public class WebAuthnUserVerificationTests : TargetTestBase
    {
        /// <summary>送る値（ブラウザの側で書き換えられる）</summary>
        private static readonly string[] Sent = { "discouraged", "preferred", "required", "" };

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public WebAuthnUserVerificationTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-561.1 サインインの options の userVerification は、送った値によらず required</summary>
        /// <param name="targetKey">core</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(CoreOnly))]
        public async Task RT56101_サインインのuserVerificationは送った値によらずrequired(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-561.1",
                    "WebAuthn のサインインの options の userVerification は、要求が送った値によらず required",
                    "**以前は、要求の `userVerification`（画面の選択。既定は preferred）をそのまま options に使い**、"
                    + "`discouraged` を送れば、**利用者の確認の無い assertion でサインインできた**（2FA を通らない 1 要素）。"
                    + "**サーバが required に決める。**",
                    "WebAuthn Level 2 §5.5・§7.2 / OWASP ASVS 5.0.0 6.3.4 / #561");

                r.Target("POST /Account/Login（submitButtonName=webauthn_signin / SequenceNo=0）");

                foreach (string sent in WebAuthnUserVerificationTests.Sent)
                {
                    r.Step("要求の userVerification を「" + (sent == "" ? "(空)" : sent) + "」にして、options を受け取る");

                    string uv = WebAuthnUserVerificationTests.UserVerificationOf(
                        await client.WebAuthnAssertionOptionsAsync(TestEnv.TestUserName(targetKey), sent), null);

                    r.VerifyEqual("userVerification は required（送った値：" + (sent == "" ? "(空)" : sent) + "）", "required", uv);
                }

                r.Done();
            }
        }

        /// <summary>RT-561.2 登録の options の userVerification は、送った値によらず required</summary>
        /// <param name="targetKey">core</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(CoreOnly))]
        public async Task RT56102_登録のuserVerificationは送った値によらずrequired(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-561.2",
                    "WebAuthn の登録の options の authenticatorSelection.userVerification は、要求が送った値によらず required",
                    "**サインインを required にしたので、利用者の確認のできない認証器は、登録しても使えない。**"
                    + "**登録の時点で、required を求める**（以前は、要求の値をそのまま使った）。",
                    "WebAuthn Level 2 §5.4.4・§7.1 / #561");

                r.Target("POST /Manage/AddWebAuthnData（sequenceNo=0）");

                foreach (string sent in WebAuthnUserVerificationTests.Sent)
                {
                    r.Step("要求の userVerification を「" + (sent == "" ? "(空)" : sent) + "」にして、options を受け取る");

                    string uv = WebAuthnUserVerificationTests.UserVerificationOf(
                        await client.WebAuthnCreationOptionsAsync(TestEnv.TestUserName(targetKey), userVerification: sent),
                        "authenticatorSelection");

                    r.VerifyEqual("authenticatorSelection.userVerification は required（送った値：" + (sent == "" ? "(空)" : sent) + "）", "required", uv);
                }

                r.Done();
            }
        }

        /// <summary>応答の画面の options から userVerification を読む</summary>
        /// <param name="html">応答の HTML</param>
        /// <param name="parent">入れ物のプロパティ（登録は authenticatorSelection。サインインは null）</param>
        /// <returns>userVerification（読めなければ、理由）</returns>
        private static string UserVerificationOf(string html, string parent)
        {
            if (html == null)
            {
                return "(応答が無い)";
            }

            string json = Html.FieldValue(html, "Fido2Data") ?? Html.FieldValue(html, "fido2Data");

            if (string.IsNullOrEmpty(json))
            {
                return "(options が無い)";
            }

            JsonElement o = JsonDocument.Parse(json).RootElement;

            if (!o.TryGetProperty("status", out JsonElement st) || st.GetString() != "ok")
            {
                return "(status が ok でない："
                    + (o.TryGetProperty("errorMessage", out JsonElement em) ? em.GetString() : "") + ")";
            }

            if (parent != null && !o.TryGetProperty(parent, out o))
            {
                return "(" + parent + " が無い)";
            }

            return o.TryGetProperty("userVerification", out JsonElement u) ? u.GetString() : "(userVerification が無い)";
        }
    }
}
