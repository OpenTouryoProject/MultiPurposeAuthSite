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
//* クラス名        ：Html
//* クラス日本語名  ：HTML応答の要約と、フォームの解析（テスト用）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/08  玄人 幸道         新規（E2Eテスト基盤）
//*  2026/09/10  玄人 幸道         form_post の自動送信フォームの解析を追加（拡張仕様のテスト）
//*  2026/10/02  玄人 幸道         画面の入力欄と検証エラーを読む口を追加（#257）
//*  2026/11/11  玄人 幸道         目印を含むフォームの属性を読む口を追加（同意画面の送信先。#359）
//*  2026/12/18  玄人 幸道         最初の form の属性を返すとき、レイアウトのサインアウトの form を飛ばすようにした（#568）
//**********************************************************************************

using System.Collections.Generic;
using System.Net;
using System.Text.RegularExpressions;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// HTML応答を読む。
    ///
    /// Describe : リダイレクトせずHTMLが返ってきたときに、何の画面かを言い当てるための要約（診断用）。
    ///   本文をそのまま出すと長く、値も含むため、タイトルと入力項目の「名前」だけを取り出す。
    ///
    /// FormAttribute / HiddenInputs : response_mode=form_post の自動送信フォームの解析（検証用）。
    ///   **値（code など）を返すので、テストの出力に出さないこと。**
    /// </summary>
    public static class Html
    {
        private static readonly Regex TitleRegex = new Regex(
            "<title[^>]*>(?<value>.*?)</title>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Singleline);

        private static readonly Regex NameRegex = new Regex(
            "<(?:input|button|select|textarea)[^>]*\\bname=\"(?<value>[^\"]+)\"",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex HeadingRegex = new Regex(
            "<h[1-4][^>]*>(?<value>.*?)</h[1-4]>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Singleline);

        private static readonly Regex FormRegex = new Regex(
            "<form\\b[^>]*>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex HiddenInputRegex = new Regex(
            "<input\\b[^>]*\\btype=\"hidden\"[^>]*>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        /// <summary>HTMLを1行で要約する（値は含めない）</summary>
        /// <param name="body">HTML</param>
        /// <returns>要約</returns>
        public static string Describe(string body)
        {
            if (string.IsNullOrEmpty(body))
            {
                return "(本文なし)";
            }

            List<string> names = new List<string>();

            foreach (Match m in NameRegex.Matches(body))
            {
                string name = m.Groups["value"].Value;

                if (!names.Contains(name))
                {
                    names.Add(name);
                }
            }

            Match title = TitleRegex.Match(body);
            Match heading = HeadingRegex.Match(body);

            return string.Format("title=\"{0}\" / h=\"{1}\" / fields=[{2}] / {3} bytes",
                title.Success ? Squash(title.Groups["value"].Value) : "-",
                heading.Success ? Squash(heading.Groups["value"].Value) : "-",
                string.Join(", ", names),
                body.Length);
        }

        /// <summary>
        /// 最初の form の属性（action / method など）を返す（無ければ null）。
        /// response_mode=form_post の自動送信フォームを確かめるために使う。
        /// </summary>
        /// <param name="body">HTML</param>
        /// <param name="attribute">属性名</param>
        /// <returns>値（HTML の文字参照は戻す）</returns>
        /// <remarks>
        /// **レイアウトのサインアウトの form（`/Account/Logout` へ POST する）は飛ばす**（#568）。
        /// **サインインした画面では、その form が本文の form より先に在る**ので、飛ばさないと、画面の form のつもりでサインアウトしてしまう。
        /// **サインアウトの form しか無い画面（確認の画面）では、それを返す。**
        /// </remarks>
        public static string FormAttribute(string body, string attribute)
        {
            if (string.IsNullOrEmpty(body))
            {
                return null;
            }

            Match first = null;

            foreach (Match form in FormRegex.Matches(body))
            {
                if (first == null)
                {
                    first = form;
                }

                if (!SignOutFormRegex.IsMatch(Attribute(form.Value, "action") ?? ""))
                {
                    return Attribute(form.Value, attribute);
                }
            }

            return first != null ? Attribute(first.Value, attribute) : null;
        }

        /// <summary>レイアウトのサインアウトの form の action（#568）</summary>
        private static readonly Regex SignOutFormRegex = new Regex(
            "/Account/Logout$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        /// <summary>
        /// 目印（ボタンの name など）を中に含む form の属性を返す（無ければ null。#359）。
        /// **同意画面の送信先（action）を読むために使う**（レイアウトのフォームが先に在っても取り違えない）。
        /// </summary>
        /// <param name="body">HTML</param>
        /// <param name="marker">form の中に在る文字列（`submit.Grant` など）</param>
        /// <param name="attribute">属性名</param>
        /// <returns>値（HTML の文字参照は戻す。属性が無ければ null）</returns>
        public static string FormAttributeContaining(string body, string marker, string attribute)
        {
            if (string.IsNullOrEmpty(body))
            {
                return null;
            }

            foreach (Match form in FormBlockRegex.Matches(body))
            {
                if (form.Value.Contains(marker))
                {
                    return Attribute(Regex.Match(form.Value, "<form\\b[^>]*>", RegexOptions.IgnoreCase).Value, attribute);
                }
            }

            return null;
        }

        private static readonly Regex FormBlockRegex = new Regex(
            "<form\\b[^>]*>.*?</form>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Singleline);

        /// <summary>
        /// hidden の input を、name → value の辞書で返す。
        /// **値には code などが入るので、テストの出力に出さないこと。**
        /// </summary>
        /// <param name="body">HTML</param>
        /// <returns>name → value</returns>
        public static Dictionary<string, string> HiddenInputs(string body)
        {
            Dictionary<string, string> result = new Dictionary<string, string>();

            if (string.IsNullOrEmpty(body))
            {
                return result;
            }

            foreach (Match m in HiddenInputRegex.Matches(body))
            {
                string name = Attribute(m.Value, "name");

                if (!string.IsNullOrEmpty(name))
                {
                    result[name] = Attribute(m.Value, "value") ?? "";
                }
            }

            return result;
        }

        /// <summary>フォームの __RequestVerificationToken を返す（無ければ空）</summary>
        /// <param name="body">HTML</param>
        /// <returns>トークン</returns>
        /// <remarks>**値は出力しないこと。**</remarks>
        public static string Antiforgery(string body)
        {
            Dictionary<string, string> hidden = Html.HiddenInputs(body);
            string token;

            return hidden.TryGetValue("__RequestVerificationToken", out token) ? token : "";
        }

        /// <summary>その名前の入力欄が在るか</summary>
        /// <param name="body">HTML</param>
        /// <param name="name">name 属性</param>
        /// <returns>在れば true</returns>
        /// <remarks>
        /// **「どの画面が返ってきたか」を、文言に依らず見るために使う**（#257）。
        /// 画面の言語は配備（サーバの既定カルチャ）で変わるので、
        /// **タイトルや見出しの文字列では判定しない。**
        /// </remarks>
        public static bool HasField(string body, string name)
        {
            if (string.IsNullOrEmpty(body))
            {
                return false;
            }

            return Regex.IsMatch(body,
                "<(?:input|button|select|textarea)[^>]*\\bname=\"" + Regex.Escape(name) + "\"",
                RegexOptions.IgnoreCase);
        }

        /// <summary>検証エラーが出ているか（要約でも欄でも）</summary>
        /// <param name="body">HTML</param>
        /// <returns>出ていれば true</returns>
        public static bool HasValidationError(string body)
        {
            if (string.IsNullOrEmpty(body))
            {
                return false;
            }

            return body.Contains("validation-summary-errors")
                || body.Contains("input-validation-error")
                || body.Contains("field-validation-error");
        }

        /// <summary>その欄のエラーになっているか</summary>
        /// <param name="body">HTML</param>
        /// <param name="name">name 属性</param>
        /// <returns>その欄のエラーなら true</returns>
        /// <remarks>
        /// **ASP.NET MVC は、エラーのある入力欄に `input-validation-error` を付ける**
        /// （net48 / net10.0 のどちらも）。
        /// **モデル全体のエラー**（`ModelState.AddModelError("", …)`）では**付かない。**
        ///
        /// **この差で「どちらのエラーか」を判定する**（#257）。
        /// 文言を読むと配備の言語に依存するため、そうしない。
        /// </remarks>
        public static bool HasFieldError(string body, string name)
        {
            if (string.IsNullOrEmpty(body))
            {
                return false;
            }

            // その name を持つタグに input-validation-error が付いているか
            foreach (Match m in Regex.Matches(body,
                "<(?:input|select|textarea)\\b[^>]*>", RegexOptions.IgnoreCase))
            {
                if (Html.Attribute(m.Value, "name") == name
                    && (Html.Attribute(m.Value, "class") ?? "").Contains("input-validation-error"))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>その名前の入力欄の値を返す（無ければ null）</summary>
        /// <param name="body">HTML</param>
        /// <param name="name">name 属性</param>
        /// <returns>value 属性（HTML の文字参照は戻す）</returns>
        /// <remarks>
        /// **編集画面に、保存した値が出ているか**を見るために使う（#257）。
        /// **秘密を持つ欄（パスワード）には使わないこと。**
        /// </remarks>
        public static string FieldValue(string body, string name)
        {
            if (string.IsNullOrEmpty(body))
            {
                return null;
            }

            foreach (Match m in Regex.Matches(body,
                "<input\\b[^>]*>", RegexOptions.IgnoreCase))
            {
                if (Html.Attribute(m.Value, "name") == name)
                {
                    return Html.Attribute(m.Value, "value");
                }
            }

            return null;
        }

        /// <summary>検証エラーの要約を1行で返す（診断用。入力値は含まない）</summary>
        /// <param name="body">HTML</param>
        /// <returns>要約</returns>
        public static string ErrorSummary(string body)
        {
            if (string.IsNullOrEmpty(body))
            {
                return "(本文なし)";
            }

            List<string> items = new List<string>();

            foreach (Match m in Regex.Matches(body,
                "<li[^>]*>(?<value>.*?)</li>",
                RegexOptions.IgnoreCase | RegexOptions.Singleline))
            {
                string text = Html.Squash(m.Groups["value"].Value);

                if (!string.IsNullOrEmpty(text) && !items.Contains(text))
                {
                    items.Add(text);
                }
            }

            return (items.Count == 0) ? "(エラーの記述なし)" : string.Join(" / ", items);
        }

        /// <summary>タグから属性の値を取り出す（無ければ null）</summary>
        /// <param name="tag">タグ</param>
        /// <param name="attribute">属性名</param>
        /// <returns>値（HTML の文字参照は戻す）</returns>
        private static string Attribute(string tag, string attribute)
        {
            Match m = Regex.Match(tag,
                "\\b" + Regex.Escape(attribute) + "=\"(?<value>[^\"]*)\"",
                RegexOptions.IgnoreCase);

            return m.Success ? WebUtility.HtmlDecode(m.Groups["value"].Value) : null;
        }

        /// <summary>タグと連続空白を潰して1行にする</summary>
        /// <param name="value">文字列</param>
        /// <returns>1行にした文字列</returns>
        private static string Squash(string value)
        {
            string text = Regex.Replace(value, "<[^>]*>", " ");
            text = Regex.Replace(text, "\\s+", " ").Trim();

            return (text.Length > 120) ? text.Substring(0, 120) + "…" : text;
        }
    }
}
