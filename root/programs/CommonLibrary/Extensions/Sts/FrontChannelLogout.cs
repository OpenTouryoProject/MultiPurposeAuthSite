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
//* クラス名        ：FrontChannelLogout
//* クラス日本語名  ：ログアウトをブラウザ経由で RP へ伝える（Front-Channel Logout 1.0 §2）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/21  玄人 幸道         新規（#310 の段階 3）
//*  2026/11/06  玄人 幸道         Open棟梁 の OAuth2AndOIDCConst に在る名前は、そちらを使うようにした（OpenTouryo#663。#337）
//*  2026/11/25  玄人 幸道         画面が進む先を、http・https の絶対 URI か同じサイトの相対パスに絞る ToContinueUrl を足した（#426）
//*  2026/12/03  玄人 幸道         URL を Open棟梁 の UriOperator.TryCreateAbsoluteUri で読むようにした（OS・版によらない読み方。OpenTouryo#728。#459）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;

namespace MultiPurposeAuthSite.Extensions.Sts
{
    /// <summary>
    /// FrontChannelLogout
    /// **ログアウトを、ブラウザ経由で RP へ伝える**（#310 の段階 3）。
    /// </summary>
    /// <remarks>
    /// **Back-Channel（段階 2）との違いは「誰が叩くか」である。**
    ///
    /// | | 誰が RP を叩くか | 届く相手 |
    /// |---|---|---|
    /// | **Back-Channel** | **OP のサーバ** | **受け口を持てる RP**（サーバを持っている） |
    /// | **Front-Channel** | **利用者のブラウザ**（`iframe`） | **ブラウザの中だけで動く RP** も届く |
    ///
    /// **この型が作るのは `iframe` の URL だけ**である。
    /// **並べて返すのはアプリ側**（**画面を出すのは Controller の役目**）。
    ///
    /// **`iss` と `sid` を付ける**（Front-Channel Logout 1.0 §2）。
    /// **RP は、どの OP の・どのセッションのログアウトかを、これで知る**
    /// （**Cookie が送られない文脈も在る**ので、URL に載せる）。
    ///
    /// **台帳は `SessionClientProvider` が持っている**（#310 の段階 1）。
    /// **`BackChannelLogout` も同じ表を読む** — **サインアウトで 2 回読むことになるが、
    /// サインアウトは稀なので、1 回に束ねる作りにはしていない**
    /// （**束ねると、どちらか一方だけを使う配備で、要らない方の判定が混ざる**）。
    /// </remarks>
    public class FrontChannelLogout
    {
        /// <summary>そのセッションの iframe の URL を並べる（#310 の段階 3）</summary>
        /// <param name="sessionId">セッションの識別子（`op_session` の値）</param>
        /// <returns>iframe に入れる URL（1 件も無ければ空）</returns>
        /// <remarks>
        /// **サインアウトの直前に呼ぶ**（**台帳を消す前**）。
        ///
        /// **`frontchannel_logout_uri` の登録が在る相手だけ**を返す。
        /// **登録が無ければ、その RP には伝えない**（**Back-Channel と同じ扱い**）。
        ///
        /// **読めなくてもサインアウトは続ける**（**伝えられないだけ**）。
        /// </remarks>
        public static List<string> GetIframeUrls(string sessionId)
        {
            List<string> urls = new List<string>();

            if (string.IsNullOrEmpty(sessionId))
            {
                return urls;
            }

            List<SessionClientProvider.Target> targets = null;

            try
            {
                targets = SessionClientProvider.GetBySession(sessionId);
            }
            catch (Exception ex)
            {
                // オペレーション・トレース・ログ出力
                Logging.MyOperationTrace(string.Format(
                    "The front-channel logout could not read the session. ({0})", ex.GetType().Name));

                return urls;
            }

            if (targets == null)
            {
                return urls;
            }

            foreach (SessionClientProvider.Target target in targets)
            {
                string uri = FrontChannelLogout.GetUri(target.ClientId);

                if (string.IsNullOrEmpty(uri))
                {
                    // **登録が無い**（**Front-Channel Logout に対応していない RP**）。
                    continue;
                }

                urls.Add(uri
                    + (uri.Contains("?") ? "&" : "?")
                    + OAuth2AndOIDCConst.iss + "=" + Uri.EscapeDataString(CmnServerParams.IssuerId ?? "")
                    + "&" + OAuth2AndOIDCConst.sid + "=" + Uri.EscapeDataString(target.Sid ?? ""));
            }

            if (0 < urls.Count)
            {
                // オペレーション・トレース・ログ出力
                //   **URL も client_id も出さない**（**どの RP と繋がっているかは配備の情報**）。
                //   **数だけ残す**（`BackChannelLogout` と同じ流儀）。
                Logging.MyOperationTrace(string.Format(
                    "The front-channel logout will notify {0} RPs.", urls.Count));
            }

            return urls;
        }

        /// <summary>その相手の frontchannel_logout_uri（送れない相手は空）</summary>
        /// <param name="clientId">ClientID</param>
        /// <returns>URL（登録が無い・使えない URL なら空）</returns>
        /// <remarks>
        /// **`https` を求め、ループバックの `http` だけ許す**
        /// （**Back-Channel と同じ規則**。`RemoteJwkSetStore.IsUsableKeySource`）。
        /// **ブラウザが開く URL** なので、**平文だと混在コンテンツとして止められることも在る。**
        /// </remarks>
        private static string GetUri(string clientId)
        {
            string registered = Helper.GetInstance().GetClientsFrontChannelLogoutUri(clientId) ?? "";

            if (string.IsNullOrEmpty(registered))
            {
                return "";
            }

            // **記号を実 URL に直す**（`test_self_fclogout`）。
            string uri = CmnEndpoints.GetRedirectUriFromConstr(registered);

            return RemoteJwkSetStore.IsUsableKeySource(uri) ? uri : "";
        }

        /// <summary>Front-Channel Logout の画面が、その後に進んでよい先か（#426）</summary>
        /// <param name="continueUrl">進む先（`post_logout_redirect_uri`・Home・認可の URL）</param>
        /// <returns>**`http`・`https` の絶対 URI か、同じサイトの相対パスなら、その値**。でなければ null</returns>
        /// <remarks>
        /// **画面はリンク（`href`）と `meta refresh` に出す**ので、**`javascript:` などのスキームを通さない**（#427 と同じく、出す側で絞る）。
        /// **`post_logout_redirect_uri` は、登録（動的登録・管理画面・構成ファイル）の値と完全一致した値**だが、
        /// **管理画面と構成ファイルではスキームを確かめていない**（動的登録は https かループバックの http に限る。#426）。
        /// **相対パスは `/` で始まり、`//`・`/\` で始まらないものだけ**（ほかのホストへ進ませない。`ClientDisplay.FromReturnUrl` と同じ）。
        /// **制御文字・空白を含む値は、どの形でも通さない**（ブラウザが除いた後に `//host` になりうる）。
        /// </remarks>
        public static string ToContinueUrl(string continueUrl)
        {
            //  **制御文字・空白を含む値は通さない**（ブラウザは URL からタブ・改行を除くので、`/\t/host` が `//host` と読まれうる。#426 の別モデルのレビューの指摘）。
            if (string.IsNullOrEmpty(continueUrl)
                || continueUrl.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            {
                return null;
            }

            if (continueUrl.StartsWith("/", StringComparison.Ordinal))
            {
                return (continueUrl.StartsWith("//", StringComparison.Ordinal)
                    || continueUrl.StartsWith("/\\", StringComparison.Ordinal)) ? null : continueUrl;
            }

            //  **読み方は Open棟梁 の `UriOperator.TryCreateAbsoluteUri`**（OS・版によらない。#459）。
            if (UriOperator.TryCreateAbsoluteUri(continueUrl, out Uri _, Uri.UriSchemeHttps, Uri.UriSchemeHttp))
            {
                return continueUrl;
            }

            return null;
        }
    }
}
