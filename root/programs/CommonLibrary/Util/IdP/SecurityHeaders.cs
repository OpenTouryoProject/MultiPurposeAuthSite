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
//* クラス名        ：SecurityHeaders
//* クラス日本語名  ：すべての応答に付ける、ブラウザ向けのセキュリティ ヘッダ（HSTS・CSP・nosniff・Referrer-Policy・X-Frame-Options）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#565）
//*  2026/12/17  玄人 幸道         CSP に script-src 'self'（設定 ContentSecurityPolicyScriptSrc で元を足す）を足した（画面のインラインのスクリプトを外に出した。#576）
//**********************************************************************************

using System;
using System.Net;

using MultiPurposeAuthSite.Co;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// **すべての応答に、ブラウザ向けのセキュリティ ヘッダを付ける**（#565。OWASP ASVS 5.0.0 3.4）。
    /// </summary>
    /// <remarks>
    /// **両版とも、画面・API・静的ファイル・エラーの、すべての応答に付ける**（net10.0 は `Startup.cs` のミドルウェア、net48 は `SecurityHeadersModule`（`Web.config` の `modules`。静的ファイルにも効く））。
    /// **以前は、画面（MVC のアクションの応答）にだけ `frame-ancestors` を付けていた**（#475。`FrameOptions`）。
    ///
    /// | ヘッダ | 値 | 根拠 |
    /// |---|---|---|
    /// | `Strict-Transport-Security` | `max-age=31536000; includeSubDomains`（設定 `HstsMaxAge`・`HstsIncludeSubDomains`）。**https の応答だけ**、**ループバックのホストには付けない** | 3.4.1（L1・L2）・RFC 6797 §7.2・§8.1 |
    /// | `Content-Security-Policy` | `object-src 'none'; base-uri 'none'; script-src 'self'; frame-ancestors 'self'`（`script-src` は設定 `ContentSecurityPolicyScriptSrc` の元を足す。#576） | 3.4.3（L2。許す一覧）・3.4.6 |
    /// | `X-Content-Type-Options` | `nosniff` | 3.4.4 |
    /// | `Referrer-Policy` | `strict-origin-when-cross-origin`（ほかのオリジンへはオリジンだけ。URL の `ReturnUrl` などを送らない） | 3.4.5 |
    /// | `X-Frame-Options` | `SAMEORIGIN`（CSP の `frame-ancestors` を知らない古いブラウザ向け） | 3.4.6・RFC 7034 |
    ///
    /// **枠に入れてよい応答（form_post の応答の画面）には、`frame-ancestors` と `X-Frame-Options` を付けない**（`FrameOptions` の remarks。`RT-457.3`）。
    /// 画面ごとの判定は MVC のフィルタ（`FrameOptionsFilter`）が持ち、応答の印（<see cref="FramableItemKey"/>）で渡す。
    ///
    /// **既に在る値は、尊重する**（先に決めた側が勝つ）。CSP は、在る指令を残し、無い指令だけを足す。
    ///
    /// **HSTS をループバック（`localhost`・`127.0.0.0/8`・`::1`）に付けないのは、開発機のほかの http のアプリを壊さないため**
    /// （ASP.NET Core の `UseHsts` の既定と同じ。ブラウザはホスト名ごとに 1 年覚える）。**E2E のサイトは localhost で動くので、HSTS は単体テストで測る。**
    /// </remarks>
    public static class SecurityHeaders
    {
        #region 名前と値

        /// <summary>Strict-Transport-Security（RFC 6797 §6.1）</summary>
        public const string HeaderStrictTransportSecurity = "Strict-Transport-Security";

        /// <summary>X-Content-Type-Options</summary>
        public const string HeaderXContentTypeOptions = "X-Content-Type-Options";

        /// <summary>X-Content-Type-Options の値</summary>
        public const string NoSniff = "nosniff";

        /// <summary>Referrer-Policy</summary>
        public const string HeaderReferrerPolicy = "Referrer-Policy";

        /// <summary>Referrer-Policy の値（ほかのオリジンへはオリジンだけ、https から http へは送らない）</summary>
        public const string StrictOriginWhenCrossOrigin = "strict-origin-when-cross-origin";

        /// <summary>CSP の object-src 'none'（プラグインの中身を読ませない。ASVS 5.0.0 3.4.3 の最小）</summary>
        public const string CspObjectSrcNone = "object-src 'none'";

        /// <summary>CSP の base-uri 'none'（`base` の要素で、相対 URL の行き先を変えさせない。ASVS 5.0.0 3.4.3 の最小）</summary>
        public const string CspBaseUriNone = "base-uri 'none'";

        /// <summary>
        /// CSP の script-src 'self'（同じオリジンのファイルのスクリプトだけを動かす。インラインのスクリプト・on* 属性・文字列の実行は動かさない。ASVS 5.0.0 3.4.3・#576）
        /// </summary>
        public const string CspScriptSrcSelf = "script-src 'self'";

        /// <summary>
        /// 応答の印（`HttpContext.Items` のキー）：この応答は枠に入れてよい（`frame-ancestors`・`X-Frame-Options` を付けない）
        /// </summary>
        public const string FramableItemKey = "urn:mpas:framable";

        #endregion

        /// <summary>
        /// 応答のヘッダに付ける
        /// </summary>
        /// <param name="get">ヘッダの値を読む（無ければ空か null）</param>
        /// <param name="set">ヘッダの値を書く</param>
        /// <param name="remove">ヘッダを消す</param>
        /// <param name="isHttps">要求が https か</param>
        /// <param name="host">要求のホスト（ポートを含まない）</param>
        /// <param name="framable">枠に入れてよい応答か（form_post の応答の画面）</param>
        public static void Apply(
            Func<string, string> get, Action<string, string> set, Action<string> remove,
            bool isHttps, string host, bool framable)
        {
            SecurityHeaders.Apply(get, set, remove, isHttps, host, framable,
                Config.HstsMaxAge, Config.HstsIncludeSubDomains, Config.ContentSecurityPolicyScriptSrc);
        }

        /// <summary>
        /// 応答のヘッダに付ける（HSTS の設定を渡す。単体テストで測る）
        /// </summary>
        /// <param name="get">ヘッダの値を読む（無ければ空か null）</param>
        /// <param name="set">ヘッダの値を書く</param>
        /// <param name="remove">ヘッダを消す</param>
        /// <param name="isHttps">要求が https か</param>
        /// <param name="host">要求のホスト（ポートを含まない）</param>
        /// <param name="framable">枠に入れてよい応答か（form_post の応答の画面）</param>
        /// <param name="hstsMaxAge">HSTS の max-age（`Config.HstsMaxAge`）</param>
        /// <param name="hstsIncludeSubDomains">HSTS の includeSubDomains（`Config.HstsIncludeSubDomains`）</param>
        /// <param name="scriptSrcSources">`script-src 'self'` の後ろに足す元（`Config.ContentSecurityPolicyScriptSrc`。空なら足さない）</param>
        public static void Apply(
            Func<string, string> get, Action<string, string> set, Action<string> remove,
            bool isHttps, string host, bool framable, long hstsMaxAge, bool hstsIncludeSubDomains,
            string scriptSrcSources = "")
        {
            string hsts = SecurityHeaders.StrictTransportSecurity(isHttps, host, hstsMaxAge, hstsIncludeSubDomains);

            if (hsts != null && string.IsNullOrEmpty(get(SecurityHeaders.HeaderStrictTransportSecurity)))
            {
                set(SecurityHeaders.HeaderStrictTransportSecurity, hsts);
            }

            if (string.IsNullOrEmpty(get(SecurityHeaders.HeaderXContentTypeOptions)))
            {
                set(SecurityHeaders.HeaderXContentTypeOptions, SecurityHeaders.NoSniff);
            }

            if (string.IsNullOrEmpty(get(SecurityHeaders.HeaderReferrerPolicy)))
            {
                set(SecurityHeaders.HeaderReferrerPolicy, SecurityHeaders.StrictOriginWhenCrossOrigin);
            }

            set(Const.HeaderContentSecurityPolicy,
                SecurityHeaders.ContentSecurityPolicy(get(Const.HeaderContentSecurityPolicy), framable, scriptSrcSources));

            if (framable)
            {
                //  **部品（net10.0 の偽造防止）が付けた `SAMEORIGIN` だけを外す**（ほかが決めた値は残す。`FrameOptionsFilter` と同じ）。
                if (get(Const.HeaderXFrameOptions) == Const.XFrameOptionsSameOrigin)
                {
                    remove(Const.HeaderXFrameOptions);
                }
            }
            else if (string.IsNullOrEmpty(get(Const.HeaderXFrameOptions)))
            {
                set(Const.HeaderXFrameOptions, Const.XFrameOptionsSameOrigin);
            }
        }

        /// <summary>
        /// 付ける `Content-Security-Policy` の値
        /// </summary>
        /// <param name="current">応答に既に在る値（無ければ空か null）</param>
        /// <param name="framable">枠に入れてよい応答か（true なら `frame-ancestors` を足さない）</param>
        /// <param name="scriptSrcSources">`script-src 'self'` の後ろに足す元（空なら足さない。読み方は `Config.ParseContentSecurityPolicyScriptSrc`）</param>
        /// <returns>
        /// **在る指令は残し、`object-src`・`base-uri`・`script-src`・`frame-ancestors` のうち無いものだけを足した値**。
        /// **既に `script-src` が在れば、設定の元も足さない**（先に決めた側が勝つ）。
        /// **指令の名前は、大文字小文字を区別しない**（CSP Level 3 §2.2.1）。
        /// **複数の方針（「,」でつながる）は、すべてが適用される**（CSP Level 3 §8.1）ので、どれかに在れば足さない。
        /// </returns>
        public static string ContentSecurityPolicy(string current, bool framable, string scriptSrcSources = "")
        {
            string value = (current ?? "").Trim().TrimEnd(';').TrimEnd();

            value = SecurityHeaders.AddDirectiveIfAbsent(value, "object-src", SecurityHeaders.CspObjectSrcNone);
            value = SecurityHeaders.AddDirectiveIfAbsent(value, "base-uri", SecurityHeaders.CspBaseUriNone);

            //  **画面はインラインのスクリプトを使わない**（#576。`ViewScriptPolicyTests`）。**外す口は作らない**（足すだけ）。
            value = SecurityHeaders.AddDirectiveIfAbsent(value, "script-src",
                string.IsNullOrEmpty(scriptSrcSources)
                ? SecurityHeaders.CspScriptSrcSelf
                : SecurityHeaders.CspScriptSrcSelf + " " + scriptSrcSources);

            if (!framable)
            {
                //  **`frame-ancestors` の足し方は #475 のまま**（`FrameOptions`）。
                value = FrameOptions.ContentSecurityPolicy(value);
            }

            return value;
        }

        /// <summary>
        /// 付ける `Strict-Transport-Security` の値
        /// </summary>
        /// <param name="isHttps">要求が https か（**http の応答には付けない**。RFC 6797 §7.2）</param>
        /// <param name="host">要求のホスト</param>
        /// <param name="maxAge">max-age（秒。0 以下なら付けない）</param>
        /// <param name="includeSubDomains">includeSubDomains を付けるか</param>
        /// <returns>値（付けないなら null）</returns>
        public static string StrictTransportSecurity(bool isHttps, string host, long maxAge, bool includeSubDomains)
        {
            if (!isHttps || maxAge <= 0 || SecurityHeaders.IsLoopbackHost(host))
            {
                return null;
            }

            return "max-age=" + maxAge + (includeSubDomains ? "; includeSubDomains" : "");
        }

        /// <summary>
        /// ループバックのホストか（`localhost`・`*.localhost`・`127.0.0.0/8`・`::1`）
        /// </summary>
        /// <param name="host">要求のホスト（IPv6 は `[` `]` で囲まれていてよい）</param>
        /// <returns>ループバックなら true（空も true。付けない側に倒す）</returns>
        public static bool IsLoopbackHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
            {
                return true;
            }

            string h = host.Trim().TrimEnd('.');

            if (string.Equals(h, "localhost", StringComparison.OrdinalIgnoreCase)
                || h.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            IPAddress address;

            if (IPAddress.TryParse(h.Trim('[', ']'), out address))
            {
                return IPAddress.IsLoopback(address);
            }

            return false;
        }

        /// <summary>指令が無ければ足す</summary>
        /// <param name="policy">方針</param>
        /// <param name="name">指令の名前</param>
        /// <param name="directive">足す指令</param>
        /// <returns>方針</returns>
        private static string AddDirectiveIfAbsent(string policy, string name, string directive)
        {
            foreach (string d in policy.Split(';', ','))
            {
                string n = d.Trim().Split(' ', '\t')[0];

                if (string.Equals(n, name, StringComparison.OrdinalIgnoreCase))
                {
                    return policy;
                }
            }

            return string.IsNullOrEmpty(policy) ? directive : policy + "; " + directive;
        }
    }
}
