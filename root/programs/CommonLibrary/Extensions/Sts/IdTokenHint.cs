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
//* クラス名        ：IdTokenHint
//* クラス日本語名  ：id_token_hint の検証（認可エンドポイントと RP-Initiated Logout で共用）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/05  玄人 幸道         新規（CmnLogoutEndpoint の検証を移し、認可エンドポイントでも使う。#476）
//**********************************************************************************

using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Util.Sts;

using System;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Security.Jwt;

namespace MultiPurposeAuthSite.Extensions.Sts
{
    /// <summary>
    /// **`id_token_hint` の検証**（認可エンドポイント（#476）と RP-Initiated Logout（#232）で共用）。
    /// </summary>
    /// <remarks>
    /// | 口 | 根拠 | 確かめること |
    /// |---|---|---|
    /// | `/authorize` | OIDC Core 1.0 §3.1.2.1・§3.1.2.2 | **自分が出した ID トークンか**（MUST）。**ヒントの利用者が、今サインインしている利用者か**（違う利用者の ID トークン・アクセス トークンを返さない。MUST NOT） |
    /// | `/end_session` | RP-Initiated Logout 1.0 §2 | 自分が出した ID トークンか（MUST）。`client_id` と `aud` の一致（呼び出し側） |
    ///
    /// **以前は `/end_session` だけが読み、認可エンドポイントは `id_token_hint` を見ていなかった**（#476）。
    /// </remarks>
    public static class IdTokenHint
    {
        /// <summary>id_token_hint を検証する（#232・#476）</summary>
        /// <param name="idTokenHint">id_token_hint</param>
        /// <param name="aud">この id_token を発行した先（client_id）</param>
        /// <param name="userName">
        /// この id_token の主体の利用者名（**`sub` から引く**。登録の `subject_types` に従い、pairwise も引ける。
        /// 引けなければ空か `"PPID: "` で始まる値で、どの利用者とも一致しない）
        /// </param>
        /// <returns>自分が発行した id_token であれば true</returns>
        /// <remarks>
        /// **`exp` は見ない。** OIDC Core 1.0 §3.1.2.2 は「RP に今か最近のセッションがあれば、`exp` を過ぎていても受けるべき（SHOULD）」とし、
        /// RP-Initiated Logout 1.0 §2 も同じ（ログアウトは期限切れの後こそ要る）。
        /// このため、期限と失効まで見る `CmnAccessToken.VerifyAccessToken` は使えず、**署名だけを検証する口**（`VerifySignature`）を使う。
        ///
        /// **`aud` に OP が入っている必要は無い**（OIDC Core 1.0 §3.1.2.1）。**`aud` が要求の `client_id` と違っても、ここでは断らない**
        /// （認可エンドポイントは、`aud` のクライアントに向けた `sub` から利用者を引いて照合するので、利用者は取り違えない）。
        ///
        /// **`sub` から利用者を引く向きにする**（`PPIDExtension.GetUserNameFromSub`。読むだけ）。
        /// **今の利用者から `sub` を作る向き（`GetSubForOIDC`）は使わない** — 作ると同時に発行の記録を書くので、照合のためだけに呼ぶと、
        /// 利用者が使っていないクライアントの記録を書いてしまう。
        ///
        /// **payload を先に読む**ので、JWT でない値でも例外にしない（#241 の `TryReadJwtPayload`）。
        /// </remarks>
        public static bool Verify(string idTokenHint, out string aud, out string userName)
        {
            aud = "";
            userName = "";

            try
            {
                JObject payload = JwtReader.TryReadPayload(idTokenHint);

                if (payload == null)
                {
                    return false;
                }

                // **自分が発行したものか**（OIDC Core 1.0 §3.1.2.2・RP-Initiated Logout 1.0 §2 の MUST）。
                if (!string.Equals(
                    (string)payload[OAuth2AndOIDCConst.iss], CmnServerParams.IssuerId, StringComparison.Ordinal))
                {
                    return false;
                }

                if (!CmnAccessToken.VerifySignature(idTokenHint))
                {
                    return false;
                }

                // aud は文字列だが、配列で来ても壊れないようにする。
                JToken audToken = payload[OAuth2AndOIDCConst.aud];

                if (audToken is JArray)
                {
                    aud = (audToken.First == null) ? "" : ((string)audToken.First ?? "");
                }
                else
                {
                    aud = (string)audToken ?? "";
                }

                string sub = (string)payload[OAuth2AndOIDCConst.sub] ?? "";

                if (string.IsNullOrEmpty(aud) || string.IsNullOrEmpty(sub))
                {
                    return false;
                }

                // **sub から利用者を引く**（登録の subject_types に従う。pairwise も引ける。#140 の段階 2）。
                userName = PPIDExtension.GetUserNameFromSub(aud, sub);

                return true;
            }
            catch
            {
                // 外から来た値なので、例外にしない（#241 と同じ扱い）。
                aud = "";
                userName = "";
                return false;
            }
        }

        /// <summary>
        /// 認可エンドポイントでの判定の結果（#476）
        /// </summary>
        public enum AuthorizeCheck
        {
            /// <summary>id_token_hint が無い（確かめることが無い）</summary>
            None,

            /// <summary>自分が出した ID トークンで、今サインインしている利用者のもの</summary>
            SameUser,

            /// <summary>自分が出した ID トークンだが、今サインインしている利用者のものではない（未サインインを含む）</summary>
            OtherUser,

            /// <summary>自分が出した ID トークンでない（`invalid_request`）</summary>
            Invalid
        }

        /// <summary>
        /// 認可エンドポイントで、id_token_hint を確かめる（#476）
        /// </summary>
        /// <param name="idTokenHint">id_token_hint（クエリか、Request Object の値）</param>
        /// <param name="currentUserName">今サインインしている利用者の名前（していなければ空）</param>
        /// <returns>AuthorizeCheck</returns>
        /// <remarks>
        /// **扱いは呼び出し側（両版の `OAuth2Authorize`）が決める**（OIDC Core 1.0 §3.1.2.1）：
        ///
        /// | 結果 | 扱い |
        /// |---|---|
        /// | `Invalid` | `invalid_request` を RP へ返す（`redirect_uri` の照合の後） |
        /// | `OtherUser` ＋ `prompt=none` | `login_required` |
        /// | `OtherUser` | **1 回だけサインインし直させる**（再認証の印で繰り返しを止める）。やり直しても違えば `login_required`（#476 で決めた） |
        /// </remarks>
        public static AuthorizeCheck CheckForAuthorize(string idTokenHint, string currentUserName)
        {
            if (string.IsNullOrEmpty(idTokenHint))
            {
                return AuthorizeCheck.None;
            }

            if (!IdTokenHint.Verify(idTokenHint, out string _, out string userName))
            {
                return AuthorizeCheck.Invalid;
            }

            return (!string.IsNullOrEmpty(currentUserName)
                    && string.Equals(userName, currentUserName, StringComparison.Ordinal))
                ? AuthorizeCheck.SameUser : AuthorizeCheck.OtherUser;
        }
    }
}
