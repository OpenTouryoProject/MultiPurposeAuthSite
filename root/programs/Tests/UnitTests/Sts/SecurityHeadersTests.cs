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
//* クラス名        ：SecurityHeadersTests
//* クラス日本語名  ：SecurityHeaders の単体テスト（HSTS の値と付ける・付けないの判定、CSP の値の作り方）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（#565）
//*  2026/12/17  玄人 幸道         CSP に script-src 'self' が付くことと、設定 ContentSecurityPolicyScriptSrc の読み方を測るようにした（#576）
//**********************************************************************************

using System.Collections.Generic;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `SecurityHeaders`（E2E は応答のヘッダを測る。**E2E のサイトは localhost で動くので、HSTS を付ける側はここで測る**）
    /// </summary>
    public class SecurityHeadersTests
    {
        /// <summary>HSTS は、https の応答で、ループバックでないホストにだけ付け、max-age と includeSubDomains は設定に従う</summary>
        /// <param name="isHttps">要求が https か</param>
        /// <param name="host">ホスト</param>
        /// <param name="maxAge">max-age</param>
        /// <param name="includeSubDomains">includeSubDomains</param>
        /// <param name="expected">付ける値（付けないなら null）</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 3.4.1 / RFC 6797 §6.1・§7.2 / #565（設計：SecurityHeaders の remarks）")]
        [InlineData(true, "idp.example.com", 31536000L, true, "max-age=31536000; includeSubDomains")]
        [InlineData(true, "idp.example.com", 31536000L, false, "max-age=31536000")]
        [InlineData(true, "idp.example.com", 63072000L, true, "max-age=63072000; includeSubDomains")]
        [InlineData(true, "idp.example.com", 0L, true, null)]
        [InlineData(false, "idp.example.com", 31536000L, true, null)]
        [InlineData(true, "localhost", 31536000L, true, null)]
        [InlineData(true, "127.0.0.1", 31536000L, true, null)]
        [InlineData(true, "[::1]", 31536000L, true, null)]
        public void HSTSはhttpsでループバックでないホストにだけ付ける(
            bool isHttps, string host, long maxAge, bool includeSubDomains, string expected)
        {
            Assert.Equal(expected, SecurityHeaders.StrictTransportSecurity(isHttps, host, maxAge, includeSubDomains));
        }

        /// <summary>ループバックのホストの判定（名前・IPv4・IPv6。似た名前の別のホストは当てない）</summary>
        /// <param name="host">ホスト</param>
        /// <param name="expected">ループバックか</param>
        [Theory]
        [Basis("#565（設計：SecurityHeaders の remarks。ASP.NET Core の UseHsts の既定と同じ）")]
        [InlineData("localhost", true)]
        [InlineData("LOCALHOST", true)]
        [InlineData("localhost.", true)]
        [InlineData("app.localhost", true)]
        [InlineData("127.0.0.1", true)]
        [InlineData("127.1.2.3", true)]
        [InlineData("::1", true)]
        [InlineData("[::1]", true)]
        [InlineData("", true)]
        [InlineData(null, true)]
        [InlineData("localhost.example.com", false)]
        [InlineData("mylocalhost", false)]
        [InlineData("128.0.0.1", false)]
        [InlineData("192.168.0.1", false)]
        [InlineData("idp.example.com", false)]
        public void ループバックのホストを見分ける(string host, bool expected)
        {
            Assert.Equal(expected, SecurityHeaders.IsLoopbackHost(host));
        }

        /// <summary>CSP は、在る指令を残し、object-src・base-uri・script-src・frame-ancestors のうち無いものだけを足す</summary>
        /// <param name="current">応答に既に在る値</param>
        /// <param name="framable">枠に入れてよい応答か</param>
        /// <param name="expected">付ける値</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 3.4.3・3.4.6 / CSP Level 3 §2.2.1・§8.1 / #565・#576（設計：SecurityHeaders の remarks）")]
        [InlineData(null, false, "object-src 'none'; base-uri 'none'; script-src 'self'; frame-ancestors 'self'")]
        [InlineData("", false, "object-src 'none'; base-uri 'none'; script-src 'self'; frame-ancestors 'self'")]
        [InlineData(null, true, "object-src 'none'; base-uri 'none'; script-src 'self'")]
        [InlineData("default-src 'self';", false, "default-src 'self'; object-src 'none'; base-uri 'none'; script-src 'self'; frame-ancestors 'self'")]
        [InlineData("OBJECT-SRC 'self'", false, "OBJECT-SRC 'self'; base-uri 'none'; script-src 'self'; frame-ancestors 'self'")]
        [InlineData("frame-ancestors 'none'", false, "frame-ancestors 'none'; object-src 'none'; base-uri 'none'; script-src 'self'")]
        [InlineData("frame-ancestors 'none'", true, "frame-ancestors 'none'; object-src 'none'; base-uri 'none'; script-src 'self'")]
        [InlineData("img-src base-uri.example", false, "img-src base-uri.example; object-src 'none'; base-uri 'none'; script-src 'self'; frame-ancestors 'self'")]
        [InlineData("object-src 'none'; base-uri 'none'; frame-ancestors 'self'", false, "object-src 'none'; base-uri 'none'; frame-ancestors 'self'; script-src 'self'")]
        [InlineData("Script-Src https://a.example", false, "Script-Src https://a.example; object-src 'none'; base-uri 'none'; frame-ancestors 'self'")]
        public void CSPは無い指令だけを足す(string current, bool framable, string expected)
        {
            Assert.Equal(expected, SecurityHeaders.ContentSecurityPolicy(current, framable));
        }

        /// <summary>script-src：設定の元を 'self' の後ろに足す。既に script-src が在れば、設定の元も足さない</summary>
        /// <param name="current">応答に既に在る値</param>
        /// <param name="sources">設定の元（読んだ後の値）</param>
        /// <param name="expected">付ける値</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 3.4.3 / CSP Level 3 §6.1.10 / #576（設計：SecurityHeaders・Config.ContentSecurityPolicyScriptSrc の remarks）")]
        [InlineData(null, "", "object-src 'none'; base-uri 'none'; script-src 'self'")]
        [InlineData(null, "https://cdn.example.com", "object-src 'none'; base-uri 'none'; script-src 'self' https://cdn.example.com")]
        [InlineData(null, "https://a.example 'sha256-abc='", "object-src 'none'; base-uri 'none'; script-src 'self' https://a.example 'sha256-abc='")]
        [InlineData("script-src 'none'", "https://cdn.example.com", "script-src 'none'; object-src 'none'; base-uri 'none'")]
        public void CSPのscript_srcに設定の元を足す(string current, string sources, string expected)
        {
            Assert.Equal(expected, SecurityHeaders.ContentSecurityPolicy(current, true, sources));
        }

        /// <summary>設定 ContentSecurityPolicyScriptSrc の読み方：空白で区切り、https のホストの元とハッシュの元だけを残す（弱める元・「;」「,」を含む元は捨てる）</summary>
        /// <param name="text">設定の値</param>
        /// <param name="expected">読んだ値</param>
        [Theory]
        [Basis("CSP Level 3 §2.2.1（指令は「;」、方針は「,」で区切る）・§2.3.1（host-source・hash-source）/ #576（設計：Config.ContentSecurityPolicyScriptSrc の remarks。script-src を外す口・弱める口は作らない）")]
        [InlineData(null, "")]
        [InlineData("", "")]
        [InlineData("   ", "")]
        [InlineData(" https://a.example   https://b.example ", "https://a.example https://b.example")]
        [InlineData("https://a.example; script-src *", "")]
        [InlineData("https://a.example;", "")]
        [InlineData("https://a.example, script-src *", "")]
        [InlineData("'self'\t'unsafe-inline'", "")]
        [InlineData("'unsafe-eval' 'unsafe-hashes' 'strict-dynamic' 'wasm-unsafe-eval' 'nonce-abc' * data: blob: https: http://a.example https://* https://", "")]
        [InlineData("https://*.cdn.example:8443/js/app.js 'sha256-AbC+/9=' 'sha512-x_y-z'", "https://*.cdn.example:8443/js/app.js 'sha256-AbC+/9=' 'sha512-x_y-z'")]
        public void ContentSecurityPolicyScriptSrcの設定を読む(string text, string expected)
        {
            Assert.Equal(expected, Config.ParseContentSecurityPolicyScriptSrc(text));
        }

        /// <summary>Apply：空の応答に、すべてのヘッダを付ける（https・ループバックでないホストなら HSTS も）</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 3.4.1・3.4.3〜3.4.6 / #565（設計：SecurityHeaders の remarks）")]
        public void Applyは空の応答にすべてのヘッダを付ける()
        {
            Dictionary<string, string> h = SecurityHeadersTests.ApplyTo(new Dictionary<string, string>(), true, "idp.example.com", false, 31536000L, true);

            Assert.Equal("max-age=31536000; includeSubDomains", h["Strict-Transport-Security"]);
            Assert.Equal("nosniff", h["X-Content-Type-Options"]);
            Assert.Equal("strict-origin-when-cross-origin", h["Referrer-Policy"]);
            Assert.Equal("object-src 'none'; base-uri 'none'; script-src 'self'; frame-ancestors 'self'", h["Content-Security-Policy"]);
            Assert.Equal("SAMEORIGIN", h["X-Frame-Options"]);
        }

        /// <summary>Apply：既に在る値（配備・部品が決めた値）は上書きしない</summary>
        [Fact]
        [Basis("#565（設計：SecurityHeaders の remarks。既に在る値は尊重する）")]
        public void Applyは既に在る値を残す()
        {
            Dictionary<string, string> h = SecurityHeadersTests.ApplyTo(new Dictionary<string, string>()
            {
                { "Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload" },
                { "X-Content-Type-Options", "nosniff" },
                { "Referrer-Policy", "no-referrer" },
                { "X-Frame-Options", "DENY" }
            }, true, "idp.example.com", false, 31536000L, true);

            Assert.Equal("max-age=63072000; includeSubDomains; preload", h["Strict-Transport-Security"]);
            Assert.Equal("no-referrer", h["Referrer-Policy"]);
            Assert.Equal("DENY", h["X-Frame-Options"]);
        }

        /// <summary>Apply：枠に入れてよい応答は、部品の SAMEORIGIN だけを外し、ほかが決めた値は残す</summary>
        /// <param name="current">応答に在った X-Frame-Options</param>
        /// <param name="expected">残る値（消えるなら null）</param>
        [Theory]
        [Basis("#475・#565（設計：SecurityHeaders・FrameOptions の remarks。RT-457.3 の枠の中の prompt=none）")]
        [InlineData(null, null)]
        [InlineData("SAMEORIGIN", null)]
        [InlineData("DENY", "DENY")]
        public void Applyは枠に入れてよい応答に枠のヘッダを付けない(string current, string expected)
        {
            Dictionary<string, string> start = new Dictionary<string, string>();

            if (current != null)
            {
                start["X-Frame-Options"] = current;
            }

            Dictionary<string, string> h = SecurityHeadersTests.ApplyTo(start, true, "idp.example.com", true, 31536000L, true);

            Assert.Equal(expected, h.ContainsKey("X-Frame-Options") ? h["X-Frame-Options"] : null);
            Assert.Equal("object-src 'none'; base-uri 'none'; script-src 'self'", h["Content-Security-Policy"]);
            Assert.Equal("nosniff", h["X-Content-Type-Options"]);
        }

        /// <summary>Apply：http の応答・ループバックのホストには HSTS を付けない</summary>
        /// <param name="isHttps">要求が https か</param>
        /// <param name="host">ホスト</param>
        [Theory]
        [Basis("RFC 6797 §7.2 / #565（設計：SecurityHeaders の remarks）")]
        [InlineData(false, "idp.example.com")]
        [InlineData(true, "localhost")]
        public void ApplyはhttpとループバックにHSTSを付けない(bool isHttps, string host)
        {
            Dictionary<string, string> h = SecurityHeadersTests.ApplyTo(new Dictionary<string, string>(), isHttps, host, false, 31536000L, true);

            Assert.False(h.ContainsKey("Strict-Transport-Security"));
            Assert.Equal("nosniff", h["X-Content-Type-Options"]);
        }

        /// <summary>設定 HstsMaxAge の読み方：空・読めない値・負の値は既定（1 年）、0 は付けない</summary>
        /// <param name="text">設定の値</param>
        /// <param name="expected">max-age</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 3.4.1 / #565（設計：Config.HstsMaxAge の remarks）")]
        [InlineData(null, 31536000L)]
        [InlineData("", 31536000L)]
        [InlineData(" ", 31536000L)]
        [InlineData("abc", 31536000L)]
        [InlineData("-1", 31536000L)]
        [InlineData("0", 0L)]
        [InlineData(" 63072000 ", 63072000L)]
        public void HstsMaxAgeの設定を読む(string text, long expected)
        {
            Assert.Equal(expected, Config.ParseHstsMaxAge(text));
        }

        /// <summary>設定 HstsIncludeSubDomains の読み方：外すのは off だけ</summary>
        /// <param name="text">設定の値</param>
        /// <param name="expected">付けるか</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 3.4.1 / #565（設計：Config.HstsIncludeSubDomains の remarks）")]
        [InlineData(null, true)]
        [InlineData("", true)]
        [InlineData("on", true)]
        [InlineData("false", true)]
        [InlineData("off", false)]
        [InlineData(" OFF ", false)]
        public void HstsIncludeSubDomainsの設定を読む(string text, bool expected)
        {
            Assert.Equal(expected, Config.ParseHstsIncludeSubDomains(text));
        }

        /// <summary>辞書を応答のヘッダに見立てて Apply を通す</summary>
        private static Dictionary<string, string> ApplyTo(
            Dictionary<string, string> headers, bool isHttps, string host, bool framable, long maxAge, bool includeSubDomains)
        {
            SecurityHeaders.Apply(
                name => headers.ContainsKey(name) ? headers[name] : null,
                (name, value) => headers[name] = value,
                name => headers.Remove(name),
                isHttps, host, framable, maxAge, includeSubDomains);

            return headers;
        }
    }
}
