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
//* クラス名        ：ScriptSourceTests
//* クラス日本語名  ：RT-576.1 CSP でスクリプトの出どころを同じオリジンに絞る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#576）
//**********************************************************************************

using System;
using System.Linq;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-576.1 すべての応答の CSP で、スクリプトの出どころを同じオリジンに絞る（`script-src 'self'`。#576）。
    /// </summary>
    /// <remarks>
    /// **以前は、CSP に `script-src` が無く、画面がインラインのスクリプト・`on*` 属性・`javascript:` の URL を使っていた**（#565 で `object-src`・`base-uri` だけを付けた）。
    /// **#576 で、画面のスクリプトを外のファイルに出し、`script-src 'self'` を付けた**（OWASP ASVS 5.0.0 3.4.3 の L2 は、許す一覧でよい）。
    /// **ブラウザが画面を動かせること（CSP の違反が出ないこと）は `RT-576.2`**（`Tests/WebUI`）が測る。ここでは応答の値を測る。
    /// 設定 `ContentSecurityPolicyScriptSrc`（足す元）は、通しの構成では空なので、単体テスト（`SecurityHeadersTests`）で測る。
    /// </remarks>
    public class ScriptSourceTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ScriptSourceTests(ITestOutputHelper output) : base(output) { }

        #region RT-576.1

        /// <summary>RT-576.1 画面・API・静的ファイル・404 の応答の CSP に、script-src 'self' が付く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT57601_すべての応答のCSPでスクリプトを同じオリジンに絞る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-576.1",
                    "画面・API・静的ファイル・ルートに合わない要求（404）の応答の CSP に、`script-src 'self'` が付き、"
                    + "`'unsafe-inline'`・`'unsafe-eval'` を許さない",
                    "**`script-src 'self'` は、同じオリジンのファイルのスクリプトだけを動かす**。"
                    + "**インラインのスクリプト・`on*` 属性・文字列の実行（`eval` など）は動かない**ので、挿し込まれたスクリプトが動かない。"
                    + "**`'unsafe-inline'`・`'unsafe-eval'` を足すと、その効きが無くなる**。",
                    "OWASP ASVS 5.0.0 3.4.3 / CSP Level 3 §6.1.10 / #576");

                r.Target("未サインインの HttpClient（" + client.Target.Key + "）");

                r.Step("(1) 画面：サインインの画面");

                HttpResponseMessage login = await client.GetAsync("/Account/Login");
                string loginBody = await login.Content.ReadAsStringAsync();

                ScriptSourceTests.Verify(r, "画面（GET /Account/Login。HTTP " + (int)login.StatusCode + "）", login);

                r.Step("(2) API：Discovery");

                HttpResponseMessage discovery = await client.GetAsync("/.well-known/openid-configuration");

                ScriptSourceTests.Verify(r, "API（GET Discovery。HTTP " + (int)discovery.StatusCode + "）", discovery);

                r.Step("(3) 静的ファイル：サインインの画面が読むスクリプト");

                //  **画面が読むものを辿る**（両版で置き場所が違う：net10.0 は wwwroot、net48 は Scripts）。
                Match js = Regex.Match(loginBody, "<script[^>]+src=\"([^\"]+login\\.js[^\"]*)\"", RegexOptions.IgnoreCase);

                r.Verify("前提：サインインの画面が、ハンドラを外のファイル（login.js）で読む", js.Success,
                    "読む", js.Success ? "読む" : "**読まない**");

                Assert.True(js.Success, "前提: サインインの画面が login.js を読むこと");

                string jsUrl = new Uri(new Uri(client.Target.Url("/")), System.Net.WebUtility.HtmlDecode(js.Groups[1].Value)).AbsoluteUri;
                HttpResponseMessage stat = await client.GetAsync(jsUrl);

                r.Verify("前提：静的ファイルが返る", (int)stat.StatusCode == 200,
                    "HTTP 200", "HTTP " + (int)stat.StatusCode + "（" + new Uri(jsUrl).AbsolutePath + "）");

                ScriptSourceTests.Verify(r, "静的ファイル（" + new Uri(jsUrl).AbsolutePath + "）", stat);

                r.Step("(4) ルートに合わない要求（404）");

                HttpResponseMessage notFound = await client.GetAsync("/rt576-no-such-path");

                ScriptSourceTests.Verify(r, "404（GET /rt576-no-such-path。HTTP " + (int)notFound.StatusCode + "）", notFound);

                r.Done();
            }
        }

        #endregion

        #region Helper

        /// <summary>応答の CSP の script-src を確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">応答の名前</param>
        /// <param name="res">応答</param>
        private static void Verify(TestReport r, string label, HttpResponseMessage res)
        {
            string csp = res.Headers.TryGetValues("Content-Security-Policy", out var values) ? string.Join(", ", values) : null;

            string scriptSrc = (csp ?? "").Split(';', ',')
                .Select(d => d.Trim())
                .FirstOrDefault(d => d.StartsWith("script-src ", StringComparison.OrdinalIgnoreCase));

            r.Verify(label + "：CSP の script-src", scriptSrc == "script-src 'self'",
                "script-src 'self'", "Content-Security-Policy=" + (csp ?? "（無し）"));

            bool weak = (csp ?? "").IndexOf("'unsafe-inline'", StringComparison.OrdinalIgnoreCase) >= 0
                || (csp ?? "").IndexOf("'unsafe-eval'", StringComparison.OrdinalIgnoreCase) >= 0;

            r.Verify(label + "：'unsafe-inline'・'unsafe-eval' を許さない", !weak,
                "許さない", weak ? "**許す**（" + csp + "）" : "許さない");
        }

        #endregion
    }
}
