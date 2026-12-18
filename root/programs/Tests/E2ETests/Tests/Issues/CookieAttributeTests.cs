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
//* クラス名        ：CookieAttributeTests
//* クラス日本語名  ：RT-566 Cookie に Secure・HttpOnly と __Host- の接頭辞を付け、認証 Cookie の SameSite を決める
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#566）
//*  2026/12/18  玄人 幸道         Open棟梁 の SessionTimeOut を除くのをやめた（雛形の FxCookieNamePrefix を __Host- にした。OpenTouryo#831・#577）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-566 サイトが書く Cookie に、`Secure`・`HttpOnly`・`__Host-` の接頭辞（`Path=/`・`Domain` なし）を付け、認証 Cookie の `SameSite` を `Lax` にする（両版）。
    /// </summary>
    /// <remarks>
    /// **OWASP ASVS 5.0.0 3.3.1（L1）は `Secure` と、`__Host-` か `__Secure-` の接頭辞を、3.3.3（L2）は `__Host-` の接頭辞を、
    /// 3.3.2（L2）は用途に合う `SameSite` を、3.3.4（L2）はスクリプトに見せない Cookie の `HttpOnly` を求める。**
    /// **以前は接頭辞がどの Cookie にも無く、`Secure` は雛形で強制していなかった**（net10.0 は要求に合わせる。net48 は認証・セッション・`auth_time` の Cookie に付かない）。
    /// **net48 の認証 Cookie には `SameSite` が無く、`auth_time` の Cookie には `HttpOnly` が無かった**（#566）。
    ///
    /// - **`Secure` を強制する配備（既定）では、すべての Cookie の名前に `__Host-` を付ける**（人の判断。平文の http で動かす配備は強制を外し、名前も今のまま）
    /// - **`__Host-` は、ブラウザが「`Secure` 付き・`Path=/`・`Domain` なし」のときだけ受け付ける**（RFC 6265bis §4.1.3.2）ので、その 3 つも測る
    /// - **HttpClient は接頭辞の規則を見ない**ので、受けた `Set-Cookie` の属性を直に見る（`IdPClient.SetCookiesSeen`。値は見ない）
    /// - 測るのは、サインインの画面・サインイン・自己テストの開始で書く Cookie（認証・セッション・偽造防止・`auth_time`・`op_session`・自己テストの途中の値）
    /// - **Open棟梁 の `SessionTimeOut` も測る**（#577）。部品は、Open棟梁 の設定 `FxCookieNamePrefix` が `__Host-` で始まるときだけ、`Path=/`・`Secure` で書く（OpenTouryo#831）ので、
    ///   **雛形の `FxCookieNamePrefix` を `__Host-` にした**（#566 では、部品がアプリのパスで書いたので、名前とパスの確かめから外していた）。
    ///   雛形は `FxSessionTimeOutCheck` を `off` にしており、サインインでセッションを切り替えるときに、値を空にした Set-Cookie だけが出る（`FxSessionAbandon`）
    ///   名前とパスの確かめからだけ外す（`Secure`・`HttpOnly` は測る）
    /// </remarks>
    public class CookieAttributeTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CookieAttributeTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-566.1 サインインと自己テストの開始で書く Cookie が、Secure・HttpOnly・__Host- を持ち、認証 Cookie は SameSite=Lax</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT56601_Cookieが接頭辞と属性を持つ(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-566.1",
                    "サインインと自己テストの開始で書く Cookie が、Secure・HttpOnly・__Host- の接頭辞（Path=/・Domain なし）を持ち、認証 Cookie は SameSite=Lax である",
                    "**ASVS 5.0.0 3.3.1・3.3.3 は `Secure` と `__Host-` の接頭辞を、3.3.4 は `HttpOnly` を、3.3.2 は用途に合う `SameSite` を求める。**"
                    + "**以前は接頭辞が無く、`Secure` は強制せず、net48 の認証 Cookie に `SameSite`、`auth_time` に `HttpOnly` が無かった**（#566）。"
                    + "**`__Host-` は `Secure`・`Path=/`・`Domain` なしでなければブラウザが捨てる**ので、それも測る。"
                    + "**Open棟梁 の `SessionTimeOut` も測る**（#577。以前は名前とパスの確かめから外していた）。",
                    "OWASP ASVS 5.0.0 3.3.1・3.3.2・3.3.3・3.3.4 / RFC 6265bis §4.1.3.2 / #566 / #577");

                r.Target("GET・POST /Account/Login、POST /Home/Saml2OAuth2Starters の Set-Cookie");

                r.Step("(1) サインインの画面を開いてサインインし、自己テストを始める");

                await client.SignInAsync();
                await client.StartSelfTestAsync("Saml2RedirectPostBinding", "normal");

                List<string> seen = client.SetCookiesSeen.ToList();

                r.Verify("Set-Cookie を受けた", 0 < seen.Count, "1 件以上", seen.Count + " 件");
                Assert.True(0 < seen.Count, "前提: Set-Cookie を受けること");

                List<string> names = seen.Select(CookieAttributeTests.NameOf).Distinct(StringComparer.Ordinal).ToList();
                r.Note("**受けた Cookie の名前**（値は出さない）：" + string.Join(", ", names));

                //  **Open棟梁 の SessionTimeOut も、__Host- の名前で受ける**（雛形の FxCookieNamePrefix。OpenTouryo#831・#577）。
                //    設定が外れると、名前が SessionTimeOut に戻り、下の確かめでは「受けていない」ことに気付けないので、名前で確かめる。
                r.Verify("Open棟梁 の SessionTimeOut を __Host-SessionTimeOut で受けた",
                    names.Contains("__Host-SessionTimeOut", StringComparer.Ordinal),
                    "__Host-SessionTimeOut あり",
                    names.Contains("__Host-SessionTimeOut", StringComparer.Ordinal) ? "__Host-SessionTimeOut あり"
                        : "無い（SessionTimeOut：" + (names.Contains("SessionTimeOut", StringComparer.Ordinal) ? "あり" : "無し") + "）");

                CookieAttributeTests.VerifySecureHostCookies(r, seen, "(2)", "(3)");

                r.Step("(4) 認証 Cookie は SameSite=Lax である");

                List<string> auth = seen.Where(c =>
                {
                    string n = CookieAttributeTests.NameOf(c);
                    return n.EndsWith("Identity.Application", StringComparison.Ordinal)
                        || n.EndsWith("ApplicationCookie", StringComparison.Ordinal);
                }).ToList();

                r.Verify("認証 Cookie の Set-Cookie を受けた", 0 < auth.Count, "1 件以上", auth.Count + " 件");
                Assert.True(0 < auth.Count, "前提: 認証 Cookie を受けること");

                CookieAttributeTests.VerifyAll(r, auth, "認証 Cookie が samesite=lax である",
                    c => (CookieAttributeTests.ValueOf(c, "samesite") ?? "").Equals("lax", StringComparison.OrdinalIgnoreCase));

                r.Done();
            }
        }

        /// <summary>
        /// すべての Set-Cookie が、Secure・HttpOnly を持ち、名前が `__Host-` で始まり、`Path=/`・`Domain` なしであることを確かめる（#566。`RT-566.2` も使う）
        /// </summary>
        /// <param name="r">TestReport</param>
        /// <param name="seen">値を除いた Set-Cookie（`IdPClient.SetCookiesSeen`）</param>
        /// <param name="stepAttributes">属性の手順の番号</param>
        /// <param name="stepName">名前・パスの手順の番号</param>
        internal static void VerifySecureHostCookies(TestReport r, List<string> seen, string stepAttributes, string stepName)
        {
            r.Step(stepAttributes + " すべての Cookie が Secure・HttpOnly を持つ");

            CookieAttributeTests.VerifyAll(r, seen, "secure を持つ", c => CookieAttributeTests.Has(c, "secure"));
            CookieAttributeTests.VerifyAll(r, seen, "httponly を持つ", c => CookieAttributeTests.Has(c, "httponly"));

            r.Step(stepName + " すべての Cookie の名前が __Host- で始まり、Path=/・Domain なしである");

            //  **Open棟梁 の SessionTimeOut も外さない**（雛形の FxCookieNamePrefix を __Host- にした。OpenTouryo#831・#577。クラスの remarks）。
            CookieAttributeTests.VerifyAll(r, seen, "名前が __Host- で始まる",
                c => CookieAttributeTests.NameOf(c).StartsWith("__Host-", StringComparison.Ordinal));
            CookieAttributeTests.VerifyAll(r, seen, "path=/ である",
                c => CookieAttributeTests.ValueOf(c, "path") == "/");
            CookieAttributeTests.VerifyAll(r, seen, "domain を持たない",
                c => CookieAttributeTests.ValueOf(c, "domain") == null);
        }

        /// <summary>名前（値を除いた Set-Cookie から。`RT-566.2` も使う）</summary>
        /// <param name="cookie">値を除いた Set-Cookie</param>
        /// <returns>名前</returns>
        internal static string CookieName(string cookie)
        {
            return CookieAttributeTests.NameOf(cookie);
        }

        /// <summary>すべての Set-Cookie が条件を満たすかを確かめる（満たさない名前を出す）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="cookies">値を除いた Set-Cookie</param>
        /// <param name="what">条件の名前</param>
        /// <param name="ok">条件</param>
        private static void VerifyAll(TestReport r, List<string> cookies, string what, Func<string, bool> ok)
        {
            List<string> ng = cookies.Where(c => !ok(c)).Select(CookieAttributeTests.NameOf)
                .Distinct(StringComparer.Ordinal).ToList();

            r.Verify("すべての Cookie が " + what, ng.Count == 0, "外れる Cookie が 0 件",
                (ng.Count == 0) ? "0 件" : "**" + ng.Count + " 件 : " + string.Join(", ", ng) + "**");
        }

        /// <summary>名前</summary>
        /// <param name="cookie">値を除いた Set-Cookie（`名前; 属性…`）</param>
        /// <returns>名前</returns>
        private static string NameOf(string cookie)
        {
            int semi = cookie.IndexOf(';');
            return ((0 <= semi) ? cookie.Substring(0, semi) : cookie).Trim();
        }

        /// <summary>属性（値の無いもの）を持つか</summary>
        /// <param name="cookie">値を除いた Set-Cookie</param>
        /// <param name="attribute">属性の名前</param>
        /// <returns>持つか</returns>
        private static bool Has(string cookie, string attribute)
        {
            return CookieAttributeTests.Attributes(cookie)
                .Any(a => a.Equals(attribute, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>属性の値（無ければ null）</summary>
        /// <param name="cookie">値を除いた Set-Cookie</param>
        /// <param name="attribute">属性の名前</param>
        /// <returns>値</returns>
        private static string ValueOf(string cookie, string attribute)
        {
            foreach (string a in CookieAttributeTests.Attributes(cookie))
            {
                int eq = a.IndexOf('=');

                if (0 <= eq && a.Substring(0, eq).Trim().Equals(attribute, StringComparison.OrdinalIgnoreCase))
                {
                    return a.Substring(eq + 1).Trim();
                }
            }

            return null;
        }

        /// <summary>属性の並び</summary>
        /// <param name="cookie">値を除いた Set-Cookie</param>
        /// <returns>属性</returns>
        private static IEnumerable<string> Attributes(string cookie)
        {
            return cookie.Split(';').Skip(1).Select(a => a.Trim()).Where(a => a.Length != 0);
        }
    }
}
