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
//* クラス名        ：SecurityHeaderTests
//* クラス日本語名  ：RT-565 すべての応答に、ブラウザ向けのセキュリティ ヘッダを付ける
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#565）
//**********************************************************************************

using System;
using System.Collections.Generic;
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
    /// RT-565 すべての応答に、ブラウザ向けのセキュリティ ヘッダ（CSP・nosniff・Referrer-Policy・X-Frame-Options・HSTS）を付ける（#565）。
    /// </summary>
    /// <remarks>
    /// **以前は、画面（MVC のアクションの応答）に `X-Frame-Options` と CSP の `frame-ancestors` だけを付けていた**（#475）。
    /// `nosniff`・`Referrer-Policy` はどの応答にも無く、HSTS は net10.0 が開発環境でないときだけ 30 日で付けていた（OWASP ASVS 5.0.0 3.4）。
    /// **両版とも、すべての応答に付けるようにした**（`SecurityHeaders`。net10.0 はミドルウェア、net48 は HTTP モジュール `SecurityHeadersModule`）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-565.1`** | **画面・API・静的ファイル・ルートに合わない要求（404）**の応答に、すべてのヘッダが付く |
    /// | **`RT-565.2`** | **form_post の応答の画面**には、`frame-ancestors`・`X-Frame-Options` を付けず、ほかのヘッダは付ける |
    ///
    /// **HSTS は、E2E では「付かない」ことしか測れない**（サイトは localhost で動き、ループバックには付けない設計）。
    /// 付ける値と、付ける・付けないの判定は、単体テスト（`SecurityHeadersTests`）で測る。
    /// </remarks>
    public class SecurityHeaderTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SecurityHeaderTests(ITestOutputHelper output) : base(output) { }

        #region RT-565.1

        /// <summary>RT-565.1 画面・API・静的ファイル・404 の応答に、ブラウザ向けのセキュリティ ヘッダが付く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT56501_すべての応答にセキュリティヘッダが付く(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-565.1",
                    "画面・API（Discovery・トークン エンドポイントのエラー）・静的ファイル・ルートに合わない要求（404）の応答に、"
                    + "`X-Content-Type-Options: nosniff`・`Referrer-Policy: strict-origin-when-cross-origin`・"
                    + "CSP の `object-src 'none'`・`base-uri 'none'`・`frame-ancestors 'self'`・`X-Frame-Options: SAMEORIGIN` が付く",
                    "**ASVS 5.0.0 3.4 は、すべての応答に付けることを求める**（3.4.4・3.4.6 は「すべての HTTP 応答」）。"
                    + "**画面だけでなく、API・静的ファイル・エラーの応答にも付く**こと（以前は画面にだけ `frame-ancestors` が付いた）。"
                    + "**HSTS は、ループバックのホスト（localhost）には付けない**（開発機のほかの http のアプリを壊さないため。#565 で決めた）。",
                    "OWASP ASVS 5.0.0 3.4.1・3.4.3・3.4.4・3.4.5・3.4.6 / #565");

                r.Target("未サインインの HttpClient（" + client.Target.Key + "）");

                r.Step("(1) 画面：サインインの画面");

                HttpResponseMessage login = await client.GetAsync("/Account/Login");
                string loginBody = await login.Content.ReadAsStringAsync();

                SecurityHeaderTests.VerifyAll(r, "画面（GET /Account/Login。HTTP " + (int)login.StatusCode + "）", login, false);

                r.Step("(2) API：Discovery と、トークン エンドポイントのエラー");

                HttpResponseMessage discovery = await client.GetAsync("/.well-known/openid-configuration");

                SecurityHeaderTests.VerifyAll(r, "API（GET Discovery。HTTP " + (int)discovery.StatusCode + "）", discovery, false);

                HttpResponseMessage token = await client.PostFormAsync("/token", new Dictionary<string, string>());

                SecurityHeaderTests.VerifyAll(r, "API のエラー（POST /token。HTTP " + (int)token.StatusCode + "）", token, false);

                r.Step("(3) 静的ファイル：サインインの画面が読むスタイル シート");

                //  **画面が読むものを辿る**（両版で置き場所が違う：net10.0 は wwwroot、net48 は Content）。
                Match css = Regex.Match(loginBody, "<link[^>]+href=\"([^\"]+\\.css)\"", RegexOptions.IgnoreCase);

                Assert.True(css.Success, "前提: サインインの画面がスタイル シートを読むこと");

                string cssUrl = new Uri(new Uri(client.Target.Url("/")), css.Groups[1].Value).AbsoluteUri;
                HttpResponseMessage stat = await client.GetAsync(cssUrl);

                r.Verify("前提：静的ファイルが返る", (int)stat.StatusCode == 200,
                    "HTTP 200", "HTTP " + (int)stat.StatusCode + "（" + new Uri(cssUrl).AbsolutePath + "）");

                SecurityHeaderTests.VerifyAll(r, "静的ファイル（" + new Uri(cssUrl).AbsolutePath + "）", stat, false);

                r.Step("(4) ルートに合わない要求（404）");

                HttpResponseMessage notFound = await client.GetAsync("/rt565-no-such-path");

                SecurityHeaderTests.VerifyAll(r, "404（GET /rt565-no-such-path。HTTP " + (int)notFound.StatusCode + "）", notFound, false);

                r.Done();
            }
        }

        #endregion

        #region RT-565.2

        /// <summary>RT-565.2 form_post の応答の画面には、枠のヘッダを付けず、ほかのヘッダは付ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT56502_form_postの画面にも枠以外のヘッダが付く(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-565.2",
                    "**form_post の応答の画面**には、`X-Frame-Options` も CSP の `frame-ancestors` も付けず、"
                    + "`nosniff`・`Referrer-Policy`・CSP の `object-src 'none'`・`base-uri 'none'` は付ける",
                    "**枠に入れてよい画面（RP が枠の中で `prompt=none` を送って結果を受ける。`RT-457.3`・`RT-475.3`）も、**"
                    + "**枠のほかのヘッダは付ける**（ASVS 5.0.0 3.4.3〜3.4.5 は応答の用途を問わない）。",
                    "OWASP ASVS 5.0.0 3.4.3・3.4.4・3.4.5 / #565（設計：SecurityHeaders の remarks。#475）");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("GET /authorize（サインイン済み。response_mode=form_post。client_name=" + KnownClients.MvcSample + "）");

                r.Step("(1) response_mode=form_post で認可を要求する");

                HttpResponseMessage res = await client.GetAsync("/authorize?" + IdPClient.BuildQuery(new Dictionary<string, string>()
                {
                    { "response_type", "code" },
                    { "client_id", reg.ClientId },
                    { "redirect_uri", reg.RedirectUri },
                    { "scope", "openid" },
                    { "state", "state-rt56502" },
                    { "nonce", "nonce-rt56502" },
                    { "response_mode", "form_post" }
                }));
                string body = await res.Content.ReadAsStringAsync();

                bool formPost = (int)res.StatusCode == 200
                    && reg.RedirectUri == Html.FormAttribute(body, "action")
                    && Html.HiddenInputs(body).ContainsKey("state");

                r.Verify("前提：form_post の応答の画面が出る（redirect_uri へ送るフォーム）", formPost,
                    "HTTP 200 の form_post の画面", formPost ? "form_post の画面" : "**HTTP " + (int)res.StatusCode + "**");

                Assert.True(formPost, "前提: form_post の応答の画面が出ること");

                SecurityHeaderTests.VerifyAll(r, "form_post の画面", res, true);

                r.Done();
            }
        }

        #endregion

        /// <summary>応答のヘッダ（複数なら「,」でつなぐ。無ければ null）</summary>
        /// <param name="res">応答</param>
        /// <param name="name">名前</param>
        /// <returns>値</returns>
        private static string Header(HttpResponseMessage res, string name)
        {
            IEnumerable<string> values;

            if (res.Headers.TryGetValues(name, out values) || res.Content.Headers.TryGetValues(name, out values))
            {
                return string.Join(",", values);
            }

            return null;
        }

        /// <summary>CSP に、その指令（名前と値）が在るか</summary>
        /// <param name="csp">CSP</param>
        /// <param name="directive">指令</param>
        /// <returns>在れば true</returns>
        private static bool HasDirective(string csp, string directive)
        {
            return csp != null && csp.Split(';', ',').Select(d => d.Trim())
                .Any(d => d.Equals(directive, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>すべてのヘッダを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="what">どの応答か</param>
        /// <param name="res">応答</param>
        /// <param name="framable">枠に入れてよい画面か（true なら、枠のヘッダが無いことを確かめる）</param>
        private static void VerifyAll(TestReport r, string what, HttpResponseMessage res, bool framable)
        {
            r.VerifyEqual(what + "：X-Content-Type-Options", "nosniff",
                SecurityHeaderTests.Header(res, "X-Content-Type-Options") ?? "（無し）");

            r.VerifyEqual(what + "：Referrer-Policy", "strict-origin-when-cross-origin",
                SecurityHeaderTests.Header(res, "Referrer-Policy") ?? "（無し）");

            string csp = SecurityHeaderTests.Header(res, "Content-Security-Policy");

            r.Verify(what + "：CSP の object-src 'none'・base-uri 'none'",
                SecurityHeaderTests.HasDirective(csp, "object-src 'none'") && SecurityHeaderTests.HasDirective(csp, "base-uri 'none'"),
                "object-src 'none'; base-uri 'none'", "Content-Security-Policy=" + (csp ?? "（無し）"));

            string xfo = SecurityHeaderTests.Header(res, "X-Frame-Options");
            bool ancestors = csp != null && csp.IndexOf("frame-ancestors", StringComparison.OrdinalIgnoreCase) >= 0;

            if (framable)
            {
                r.VerifyEqual(what + "：X-Frame-Options を付けない", "（無し）", xfo ?? "（無し）");
                r.Verify(what + "：CSP の frame-ancestors を付けない", !ancestors,
                    "frame-ancestors 無し", "Content-Security-Policy=" + (csp ?? "（無し）"));
            }
            else
            {
                //  **2 つ付くと、ブラウザによっては無視する**ので、1 つであることも見る（`RT-475.*` と同じ）。
                r.VerifyEqual(what + "：X-Frame-Options", "SAMEORIGIN", xfo ?? "（無し）");
                r.Verify(what + "：CSP の frame-ancestors 'self'", SecurityHeaderTests.HasDirective(csp, "frame-ancestors 'self'"),
                    "frame-ancestors 'self'", "Content-Security-Policy=" + (csp ?? "（無し）"));
            }

            r.VerifyEqual(what + "：Strict-Transport-Security（localhost には付けない）", "（無し）",
                SecurityHeaderTests.Header(res, "Strict-Transport-Security") ?? "（無し）");
        }
    }
}
