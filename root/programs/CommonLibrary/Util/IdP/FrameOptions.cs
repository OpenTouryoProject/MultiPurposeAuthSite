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
//* クラス名        ：FrameOptions
//* クラス日本語名  ：画面の応答に付ける、枠への埋め込みを防ぐヘッダ（X-Frame-Options・CSP の frame-ancestors）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/05  玄人 幸道         新規（#475）
//**********************************************************************************

using System;

using MultiPurposeAuthSite.Co;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// **画面（View）の応答に、枠（`iframe`）への埋め込みを防ぐヘッダを付ける**（#475）。
    /// </summary>
    /// <remarks>
    /// **OIDC Core 1.0 §3.1.2.3**：OP は、利用者とやり取りする画面で、CSRF とクリックジャッキングを防ぐ（MUST）。
    /// RFC 6749 §10.13・RFC 9700 §4.16 も、認可サーバの画面を、ほかのサイトの枠に入れさせないことを求める。
    ///
    /// **付けるもの**：`X-Frame-Options: SAMEORIGIN`（古いブラウザ）と、CSP の `frame-ancestors 'self'`（CSP Level 3）。
    /// **同じオリジンの枠には入れてよい**（以前、偽造防止の部品が付けていた値と同じ）。
    ///
    /// **偽造防止の部品の既定には頼らない。** **ASP.NET Core の部品は、偽造防止の Cookie を新しく作った応答にだけ**
    /// `X-Frame-Options` を付ける。**サインインの画面で Cookie ができた後の画面（同意の画面など）には付いていなかった**（#475）。
    /// net48 の部品も、偽造防止のトークンを出す画面にしか付けない。**両版とも、MVC のグローバルなフィルタで、アクションが走った応答すべてに付ける**
    /// （画面の応答はすべてアクションから返る。アクションの前に返る応答（認可のフィルタのサインインへのリダイレクト、ルートに合わない 404）は画面ではないので、付かなくてよい）。
    ///
    /// **form_post の応答の画面（`FormPost.cshtml`）には付けない。** **RP は、枠の中で `prompt=none` を送り、**
    /// **この画面で結果を受け取る**（無音の認可。`RT-457.3`）。**利用者が押すボタンが無く、自動で送るだけ**なので、クリックジャッキングは当たらない。
    /// </remarks>
    public static class FrameOptions
    {
        /// <summary>
        /// 枠に入れてよい画面（付けない画面）の名前：form_post の応答の画面
        /// </summary>
        public const string FramableViewFormPost = "FormPost";

        /// <summary>
        /// この画面の応答に、ヘッダを付けるか
        /// </summary>
        /// <param name="viewName">
        /// 画面の名前（`View("FormPost")` の名前）。**名前を指定しない `View()` は空か null**（アクションの名前の画面）で、付ける。
        /// </param>
        /// <returns>付けるなら true</returns>
        public static bool AppliesTo(string viewName)
        {
            return !string.Equals(viewName, FrameOptions.FramableViewFormPost, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// 付ける `Content-Security-Policy` の値
        /// </summary>
        /// <param name="current">応答に既に在る値（無ければ空か null）</param>
        /// <returns>
        /// **既に `frame-ancestors` が在れば、そのまま**（先に決めた側を尊重する）。
        /// **無ければ、`frame-ancestors 'self'` を足した値**（既に在るほかの指令は残す）。
        /// </returns>
        public static string ContentSecurityPolicy(string current)
        {
            if (string.IsNullOrWhiteSpace(current))
            {
                return Const.CspFrameAncestorsSelf;
            }

            //  **指令の名前は、大文字小文字を区別しない**（CSP Level 3 §2.2.1）。
            //  **複数の方針は「,」でつながる**（ヘッダが 2 つ在ると、net10.0 は 1 つの文字列にして渡す）ので、「,」でも分ける。
            //  **複数の方針は、すべてが適用される**（CSP Level 3 §8.1）ので、どれかに `frame-ancestors` が在れば、足さずにそのまま返してよい。
            foreach (string directive in current.Split(';', ','))
            {
                string name = directive.Trim().Split(' ', '\t')[0];

                if (string.Equals(name, Const.CspFrameAncestors, StringComparison.OrdinalIgnoreCase))
                {
                    return current;
                }
            }

            return current.TrimEnd().TrimEnd(';') + "; " + Const.CspFrameAncestorsSelf;
        }
    }
}
