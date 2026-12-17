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
//* クラス名        ：ViewScriptPolicyTests
//* クラス日本語名  ：画面がインラインのスクリプトを使わないことのテスト（#576）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（#576）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// **両版の画面（Views）と、サイトの JS が、CSP の `script-src 'self'` で動く形か**（#576）。
    /// **インラインの `&lt;script&gt;`・`on*` 属性・`javascript:` の URL は、`'self'` では動かない**ので、画面に足すと、ブラウザで黙って動かなくなる
    /// （HttpClient の E2E は画面のスクリプトを動かさないので、気付けない）。ここで、足したことに気付く。
    /// </summary>
    public class ViewScriptPolicyTests
    {
        /// <summary>画面の置き場所（両版）</summary>
        public static IEnumerable<object[]> ViewRoots()
        {
            yield return new object[] { Path.Combine("MultiPurposeAuthSite", "MultiPurposeAuthSite", "Views") };
            yield return new object[] { Path.Combine("MultiPurposeAuthSiteCore", "MultiPurposeAuthSiteCore", "Views") };
        }

        /// <summary>サイトの JS の置き場所（両版。第三者のライブラリ（lib・jQuery・Bootstrap）は除く）</summary>
        public static IEnumerable<object[]> ScriptRoots()
        {
            yield return new object[] { Path.Combine("MultiPurposeAuthSite", "MultiPurposeAuthSite", "Scripts", "touryo") };
            yield return new object[] { Path.Combine("MultiPurposeAuthSite", "MultiPurposeAuthSite", "Scripts", "multiauthsite") };
            yield return new object[] { Path.Combine("MultiPurposeAuthSite", "MultiPurposeAuthSite", "Scripts", "app") };
            yield return new object[] { Path.Combine("MultiPurposeAuthSiteCore", "MultiPurposeAuthSiteCore", "wwwroot", "js") };
        }

        /// <summary>画面に、インラインの script 要素・on* 属性・javascript: の URL が無い</summary>
        /// <param name="root">画面の置き場所</param>
        [Theory]
        [Basis("CSP Level 3 §6.1.10（script-src の Inline Check。インラインのスクリプトと on* 属性）/ OWASP ASVS 5.0.0 3.4.3 / #576")]
        [MemberData(nameof(ViewRoots))]
        public void 画面にインラインのスクリプトが無い(string root)
        {
            List<string> found = new List<string>();

            foreach (string file in Directory.GetFiles(ViewScriptPolicyTests.Find(root), "*.cshtml", SearchOption.AllDirectories))
            {
                // Razor のコメント（@* … *@）は出力されないので除く
                string text = Regex.Replace(File.ReadAllText(file), @"@\*.*?\*@", "", RegexOptions.Singleline);

                foreach (Match m in Regex.Matches(text, @"<script\b[^>]*>", RegexOptions.IgnoreCase))
                {
                    if (!Regex.IsMatch(m.Value, @"\ssrc\s*=", RegexOptions.IgnoreCase))
                    {
                        found.Add(Path.GetFileName(file) + " : " + m.Value);
                    }
                }

                //  **on* 属性は、HTML の属性だけでなく、HTML ヘルパの属性のオブジェクト（`new { onsubmit = "…" }`）からも出る**
                //  （#576 の 1 回目の書き換えでは HTML の属性しか見ておらず、フォームの `onsubmit` を見落とした。`RT-576.2` で見つかった）。
                foreach (Match m in Regex.Matches(text, @"(?<![\w-])on[a-z]{3,}\s*=", RegexOptions.IgnoreCase))
                {
                    int start = Math.Max(0, m.Index - 30);
                    found.Add(Path.GetFileName(file) + " : …" + text.Substring(start, m.Index + m.Length - start).Replace("\r", "").Replace("\n", " "));
                }

                foreach (Match m in Regex.Matches(text, @"javascript\s*:", RegexOptions.IgnoreCase))
                {
                    found.Add(Path.GetFileName(file) + " : " + m.Value);
                }
            }

            Assert.Empty(found);
        }

        /// <summary>サイトの JS が、文字列を実行しない（eval・new Function・文字列を渡す setTimeout / setInterval）</summary>
        /// <param name="root">JS の置き場所</param>
        [Theory]
        [Basis("CSP Level 3 §6.1.10（script-src が eval()・Function()・関数でない引数の setTimeout() / setInterval() を 'unsafe-eval' で制限する）/ OWASP ASVS 5.0.0 3.4.3 / #576")]
        [MemberData(nameof(ScriptRoots))]
        public void サイトのJSが文字列を実行しない(string root)
        {
            string dir = ViewScriptPolicyTests.Find(root);
            List<string> found = new List<string>();

            foreach (string file in Directory.GetFiles(dir, "*.js", SearchOption.AllDirectories)
                .Where(f => !f.EndsWith(".min.js", StringComparison.OrdinalIgnoreCase)))
            {
                string text = File.ReadAllText(file);

                foreach (Match m in Regex.Matches(text, @"\beval\s*\(|\bnew\s+Function\s*\(|\bset(Timeout|Interval)\s*\(\s*[""']"))
                {
                    found.Add(Path.GetFileName(file) + " : " + m.Value);
                }
            }

            Assert.Empty(found);
        }

        /// <summary>root/programs からの相対パスを、実行の場所から上へ探す</summary>
        private static string Find(string relative)
        {
            for (DirectoryInfo dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
            {
                string path = Path.Combine(dir.FullName, "root", "programs", relative);

                if (Directory.Exists(path))
                {
                    return path;
                }
            }

            throw new DirectoryNotFoundException(relative);
        }
    }
}
