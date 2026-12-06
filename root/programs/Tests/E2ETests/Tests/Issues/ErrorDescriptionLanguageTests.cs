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
//* クラス名        ：ErrorDescriptionLanguageTests
//* クラス日本語名  ：RT-474 error_description は要求の言語で地域化しない（エラー画面は地域化する）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/06  玄人 幸道         新規（#474）
//**********************************************************************************

using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-474 `error_description` は、要求の言語（`Accept-Language: ja-JP`）で地域化しない（RFC 6749 §5.2。#474）。
    /// </summary>
    /// <remarks>
    /// **E2E の IdPClient は `Accept-Language: ja-JP` を送る**（#348）。**以前は、その要求への `error_description` が日本語になっていた。**
    /// **利用者に見せるエラー画面は、今までどおり要求の言語で出す**（#474 で決めた）。
    /// </remarks>
    public class ErrorDescriptionLanguageTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ErrorDescriptionLanguageTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-474.1 トークン エンドポイントの error_description は、要求が ja-JP でも RFC 6749 §5.2 の文字だけ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47401_トークンのerror_descriptionは地域化しない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                TestReport r = this.Report("RT-474.1",
                    "トークン エンドポイントのエラー（ROPC の誤ったパスワード）の `error_description` は、要求の言語が日本語（`Accept-Language: ja-JP`）でも、"
                    + "RFC 6749 §5.2 の文字（%x20-21 / %x23-5B / %x5D-7E）だけ",
                    "**`error_description` に、この範囲の外の文字を入れてはならない**（RFC 6749 §5.2 の MUST NOT）。"
                    + "**以前は、地域化したリソースを要求の言語で引いていたので、日本語になっていた。**",
                    "RFC 6749 §5.2 / #474");

                r.Target("POST /token（grant_type=password。client_name=" + KnownClients.MvcSample + "。Accept-Language: ja-JP）");

                r.Step("(1) 実在する利用者 ＋ 誤ったパスワードで、トークンを要求する");

                JsonResponse res = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "password" },
                    { "username", TestEnv.TestUserName(targetKey) },
                    { "password", "WRONG-PASSWORD-WRONG-PASSWORD" },
                    { "scope", "email" },
                    { "client_id", reg.ClientId },
                    { "client_secret", reg.ClientSecret }
                });

                r.VerifyEqual("error", "invalid_grant", res.Error ?? "（無し）");

                string desc = res.ErrorDescription ?? "";

                r.Verify("error_description が在る", desc.Length > 0, "在る", desc.Length > 0 ? "在る" : "**無い**");

                string bad = new string(desc.Where(c => !ErrorDescriptionLanguageTests.IsErrorChar(c)).Distinct().ToArray());

                r.Verify("**error_description は RFC 6749 §5.2 の文字だけ**（日本語にならない）",
                    desc.Length > 0 && bad.Length == 0, "範囲の外の文字は無い",
                    bad.Length == 0 ? desc : "**範囲の外の文字が在る**（" + desc + "）");

                r.Done();
            }
        }

        /// <summary>RT-474.2 認可エンドポイントのエラー画面の説明は、要求の言語（ja-JP）で出す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47402_認可のエラー画面の説明は地域化する(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-474.2",
                    "認可エンドポイントのエラー画面（登録の無い `client_id`）の説明は、要求の言語（`Accept-Language: ja-JP`）で出す",
                    "**RP へ返す `error_description` は地域化しない**（RFC 6749 §5.2。RT-474.1）が、"
                    + "**利用者に見せるエラー画面の文面は、今までどおり要求の言語で出す**（#474 で決めた）。"
                    + "**登録の無い `client_id` は RP へ返さず、エラー画面にする**（RFC 6749 §4.1.2.1）。",
                    "RFC 6749 §4.1.2.1 / #474（設計：ErrorDescriptions.ForScreen の remarks）");

                r.Target("GET /authorize（client_id=登録の無い値。Accept-Language: ja-JP）");

                r.Step("(1) 登録の無い client_id で認可を要求する");

                AuthZResponse authz = await client.AuthorizeAsync(new Dictionary<string, string>()
                {
                    { "response_type", "code" },
                    { "client_id", "no-such-client-rt474" },
                    { "redirect_uri", "https://rp.example/cb" },
                    { "scope", "openid" },
                    { "state", "state-rt47402" }
                });

                //  **net10.0 版の Razor は、ASCII でない文字を文字参照（`&#x...;`）で出す**ので、復号してから見る。
                string body = WebUtility.HtmlDecode(authz.Body ?? "");

                r.Verify("RP へ返さず、エラー画面になる",
                    authz.Where == ParameterLocation.None && body.Contains("text-danger"),
                    "エラー画面", authz.Where == ParameterLocation.None ? Html.Describe(body) : "**" + authz.ToString() + "**");

                r.Verify("**説明は日本語**（ja.resx の Invalid_client_id）",
                    body.Contains("無効なclient_idです。"),
                    "「無効なclient_idです。」が在る", Html.Describe(body));

                r.Done();
            }
        }

        /// <summary>RFC 6749 §5.2 の error_description に使える文字（%x20-21 / %x23-5B / %x5D-7E）</summary>
        private static bool IsErrorChar(char c)
        {
            return (c >= 0x20 && c <= 0x21) || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E);
        }
    }
}
