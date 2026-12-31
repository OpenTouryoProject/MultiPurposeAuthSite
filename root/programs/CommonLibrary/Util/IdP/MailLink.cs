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
//* クラス名        ：MailLink
//* クラス日本語名  ：メールに書くリンク（絶対 URL）を、設定のサイトの URL から作る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/29  玄人 幸道         新規（#624）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

using System;

/// <summary>MultiPurposeAuthSite.Util.IdP</summary>
namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>メールに書くリンク（絶対 URL）を、設定のサイトの URL から作る（#624）</summary>
    /// <remarks>
    /// **メールのリンクのホストは、要求の `Host` から決めない。**
    /// **以前は `Url.Action(…, protocol: 要求のスキーム)` で作っていた**ので、`Host` を偽った「パスワードの失念」の要求で、
    /// **本人に届くリセットのリンクが、偽ったホストを指した**（リセットのトークンが、そのホストへ渡る。Host header poisoning）。
    ///
    /// **基底は `OAuth2AuthorizationServerEndpointsRootURI`**（Discovery が広告する口と同じ。DPoP の `htu` の照合と同じく、
    /// 要求の `Host` ではなく、この値を使う。#311）。**この値は仮想ディレクトリを含む**ので、
    /// **リンクのパスからは、アプリのパス（`PathBase`・`ApplicationPath`）を外してつなぐ**（重ならないように）。
    ///
    /// **基底が空・読めないなら、リンクを作らない（null）**。呼び出し側はメールを送らずにログに残す
    /// （**要求の `Host` へ戻すと、設定の書き漏れで弱点が戻る**）。
    /// </remarks>
    public static class MailLink
    {
        /// <summary>アプリの中の URL（`Url.Action` の相対の結果）から、メールに書く絶対 URL を作る</summary>
        /// <param name="appRelativeUrl">アプリの中の URL（`/` で始まる。アプリのパスを含んでよい）</param>
        /// <param name="pathBase">アプリのパス（`/MultiPurposeAuthSite` など。根なら空）</param>
        /// <returns>絶対 URL（基底が空・読めないなら null）</returns>
        public static string Of(string appRelativeUrl, string pathBase)
        {
            return MailLink.Of(Config.OAuth2AuthorizationServerEndpointsRootURI, appRelativeUrl, pathBase);
        }

        /// <summary>基底を指定して、メールに書く絶対 URL を作る（単体テストのため）</summary>
        /// <param name="root">サイトの URL（`OAuth2AuthorizationServerEndpointsRootURI`）</param>
        /// <param name="appRelativeUrl">アプリの中の URL（`/` で始まる。アプリのパスを含んでよい）</param>
        /// <param name="pathBase">アプリのパス（根なら空）</param>
        /// <returns>絶対 URL（基底が空・読めないなら null）</returns>
        public static string Of(string root, string appRelativeUrl, string pathBase)
        {
            if (string.IsNullOrWhiteSpace(root) || string.IsNullOrEmpty(appRelativeUrl))
            {
                return null;
            }

            //  **基底は http・https の絶対 URI だけ**（利用者情報・クエリ・フラグメントを持たない）
            Uri rootUri;
            if (!Uri.TryCreate(root.Trim(), UriKind.Absolute, out rootUri)
                || !(rootUri.Scheme == Uri.UriSchemeHttps || rootUri.Scheme == Uri.UriSchemeHttp)
                || !string.IsNullOrEmpty(rootUri.UserInfo)
                || !string.IsNullOrEmpty(rootUri.Query) || !string.IsNullOrEmpty(rootUri.Fragment))
            {
                return null;
            }

            //  **相対でない値（`//host`・`https://…`）は受けない**（呼び出し側の誤り。ほかのホストへ向けない）
            if (!appRelativeUrl.StartsWith("/", StringComparison.Ordinal)
                || appRelativeUrl.StartsWith("//", StringComparison.Ordinal)
                || appRelativeUrl.StartsWith("/\\", StringComparison.Ordinal))
            {
                return null;
            }

            string path = MailLink.WithoutPathBase(appRelativeUrl, pathBase);

            return root.Trim().TrimEnd('/') + path;
        }

        /// <summary>アプリの中の URL から、先頭のアプリのパスを外す</summary>
        /// <param name="appRelativeUrl">アプリの中の URL</param>
        /// <param name="pathBase">アプリのパス</param>
        /// <returns>アプリの根からの URL（`/` で始まる）</returns>
        /// <remarks>
        /// **区切り（`/`・`?`・`#`・終わり）まで一致したときだけ外す**（`/MultiPurposeAuthSiteX` を `/MultiPurposeAuthSite` で外さない）。
        /// **大文字小文字は区別しない**（IIS の仮想ディレクトリは区別しない）。
        /// </remarks>
        private static string WithoutPathBase(string appRelativeUrl, string pathBase)
        {
            string pb = (pathBase ?? "").TrimEnd('/');

            if (pb.Length == 0 || !appRelativeUrl.StartsWith(pb, StringComparison.OrdinalIgnoreCase))
            {
                return appRelativeUrl;
            }

            if (appRelativeUrl.Length == pb.Length)
            {
                return "/";
            }

            char next = appRelativeUrl[pb.Length];

            if (next == '/')
            {
                return appRelativeUrl.Substring(pb.Length);
            }

            if (next == '?' || next == '#')
            {
                return "/" + appRelativeUrl.Substring(pb.Length);
            }

            return appRelativeUrl;
        }
    }
}
