//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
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
//* クラス名        ：Logging
//* クラス日本語名  ：Logging（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/06/14  西野 大介         新規
//*  2026/10/25  玄人 幸道         エラー応答を記録する MyOperationTraceForErrorResponse を追加（障害対応のため。#294）
//*  2026/11/05  玄人 幸道         Basic の復号前の値で通ったクライアントを記録する MyOperationTraceForRawBasicCredentials を追加（#320）
//*  2026/12/31  玄人 幸道         例外を 1 行に縮める ExceptionSummary を追加（種類・Message・スタック。まれな例外の出どころをログから引くため。#637）
//*  2027/01/02  玄人 幸道         MyOperationTrace で、行の全体の改行・制御文字を符号化する（ToOperationLine。ログの偽造。#657）
//*  2027/01/02  玄人 幸道         認証の失敗を OPERATION に記録する MyAuthenticationFailureTrace を追加（OWASP ASVS 5.0.0 16.3.1。#654）
//*  2027/01/02  玄人 幸道         2FA の失敗の手段・理由と、認可の失敗の行（MyAuthorizationFailureTrace）を追加（#654）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Claims;
using System.Diagnostics;
using System.Runtime.ExceptionServices;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite.Log
{
    /// <summary>Logging</summary>
    /// <remarks>
    /// DebugTraceは、別フラグ（EnableDebugTraceLog）で制御
    /// </remarks>
    public class Logging
    {
        #region ACCESS
        /// <summary>MyDebugTrace</summary>
        /// <param name="log">string</param>
        public static void MyDebugTrace(string log)
        {
            // デバッグ時にログ出力
            if (Config.IsDebug)
            {
                Debug.WriteLine(log);
            }

            // プロビジョニング、プロダクト環境
            if (Config.EnableDebugTraceLog)
            {
                LogIF.DebugLog("ACCESS", log);
            }
        }

        /// <summary>MyDebugLogForEx</summary>
        /// <param name="log">string</param>
        public static void MyDebugLogForEx(Exception ex)
        {
            if (Config.IsDebug)
            {
                // デバッグ時
                Debug.WriteLine(ex.ToString());
                LogIF.DebugLog("ACCESS", ex.ToString());
            }
            else
            {
                // プロビジョニング、プロダクト環境
                LogIF.DebugLog("ACCESS", ex.ToString());
            }
        }
        #endregion

        #region SQLTRACE
        /// <summary>MyDebugSQLTrace</summary>
        /// <param name="log">string</param>
        public static void MyDebugSQLTrace(string log)
        {
            // デバッグ時
            if (Config.IsDebug)
            {
                Debug.WriteLine(log);
            }

            // プロビジョニング、プロダクト環境
            if (Config.EnableDebugTraceLog)
            {
                LogIF.DebugLog("SQLTRACE", log);
            }
        }

        /// <summary>MySQLLogForEx</summary>
        /// <param name="log">string</param>
        public static void MySQLLogForEx(Exception ex)
        {
            if (Config.IsDebug)
            {
                // デバッグ時
                Debug.WriteLine(ex.ToString());
                LogIF.DebugLog("SQLTRACE", ex.ToString());
            }
            else
            {
                // プロビジョニング、プロダクト環境
                LogIF.DebugLog("SQLTRACE", ex.ToString());
            }

            if (ex is StopUserStoreException)
            {
                // ユーザストアを停止させる例外

                // スタックトレースを保って ex を throw
                //string trace = Environment.StackTrace;
                ExceptionDispatchInfo.Capture(ex).Throw();
            }
        }
        #endregion

        #region OPERATION
        /// <summary>
        /// 操作ログ（OPERATION）に書く行を、1 行に保つ（#657）
        /// </summary>
        /// <param name="log">書く行</param>
        /// <returns>改行・制御文字（タブを除く）・U+2028・U+2029 を %XX にした行（ほかの文字と , と % は変えない。null・空はそのまま）</returns>
        /// <remarks>
        /// **操作ログの行は、利用者名などの外の値を `string.Format` でそのまま埋める**（呼ぶ箇所は多い）。
        /// **以前は符号化していなかった**ので、改行を含む利用者名で、行の頭から始まる偽の行を足せた（ログの偽造。CWE-117。OWASP ASVS 5.0.0 16.4.1）。
        /// **値ごとではなく、書き出しの口でまとめて符号化する**（人の判断。呼ぶ箇所の足し忘れで、再び分かれないため）。
        /// 符号化は Open棟梁 の `LogSanitizer.EncodeTrailingField`（OpenTouryo#860）。**制御文字を含まない行は変わらない。**
        /// 複数行を書きたい値（例外の `ToString()`）は、呼ぶ側で <see cref="ExceptionSummary"/> に縮める。
        /// </remarks>
        public static string ToOperationLine(string log)
        {
            return LogSanitizer.EncodeTrailingField(log);
        }

        /// <summary>MyOperationTrace</summary>
        /// <param name="log">string</param>
        /// <remarks>**行は <see cref="ToOperationLine"/> で 1 行に保つ**（#657）。</remarks>
        public static void MyOperationTrace(string log)
        {
            log = Logging.ToOperationLine(log);

            if (Config.IsDebug)
            {
                // デバッグ時
                Debug.WriteLine(log);
                LogIF.DebugLog("OPERATION", log);

            }
            else
            {
                // 本番時
                LogIF.DebugLog("OPERATION", log);
            }
        }

        #region 認証の失敗（#654）

        /// <summary>認証の失敗の行の目印（行の頭の文言。E2E もこれで引く）</summary>
        public const string AuthenticationFailedMarker = "Authentication failed";

        /// <summary>認証の手段（行の `method`）</summary>
        public static class AuthMethod
        {
            /// <summary>サインインの画面のパスワード</summary>
            public const string Password = "password";
            /// <summary>サインインの画面のパスキー（WebAuthn）</summary>
            public const string Passkey = "passkey";
            /// <summary>トークン エンドポイントの ROPC（`grant_type=password`）</summary>
            public const string Ropc = "ropc";
            /// <summary>2FA のコード（Email・SMS。画面で入れたもの）</summary>
            public const string TwoFactorCode = "2fa_code";
            /// <summary>2FA のプッシュ（認証デバイスで承認したもの）</summary>
            public const string TwoFactorPush = "2fa_push";
            /// <summary>2FA の認証アプリ（TOTP）</summary>
            public const string TwoFactorAuthenticator = "2fa_authenticator";
            /// <summary>2FA の回復コード</summary>
            public const string TwoFactorRecoveryCode = "2fa_recovery_code";
        }

        /// <summary>失敗の理由（行の `reason`）</summary>
        public static class AuthFailureReason
        {
            /// <summary>入れた利用者名・メアドの利用者が居ない</summary>
            public const string UnknownUser = "unknown_user";
            /// <summary>パスワード（資格情報）が合わない</summary>
            public const string WrongPassword = "wrong_password";
            /// <summary>この失敗で、ロックアウトが掛かった</summary>
            public const string LockoutStarted = "lockout_started";
            /// <summary>ロックアウトの間の試み（資格情報は確かめない）</summary>
            public const string LockedOut = "locked_out";
            /// <summary>資格情報は合ったが、メアドが未確認</summary>
            public const string EmailNotConfirmed = "email_not_confirmed";
            /// <summary>パスキーの assertion が通らない（署名・challenge・利用者の確認など）</summary>
            public const string InvalidAssertion = "invalid_assertion";
            /// <summary>パスキーの資格情報の持ち主が居ない（削除済みなど）</summary>
            public const string UnknownCredential = "unknown_credential";
            /// <summary>2FA のコードが合わない（期限切れ・使用済みを含む）</summary>
            public const string WrongCode = "wrong_code";
        }

        /// <summary>2FA の失敗の理由を、試みの前と後のロックアウトの状態から決める（#654）</summary>
        /// <param name="wasLockedOut">試みの前に、ロックアウトが掛かっていたか</param>
        /// <param name="isLockedOut">試みの後に、ロックアウトが掛かっているか</param>
        /// <returns>理由（<see cref="AuthFailureReason"/>）</returns>
        /// <remarks>
        /// **部品（ASP.NET Identity）は、この失敗でロックアウトが掛かっても、失敗（Failure）を返す**ことがあるので、
        /// 戻り値ではなく、試みの前と後の状態で決める。
        /// </remarks>
        public static string TwoFactorFailureReason(bool wasLockedOut, bool isLockedOut)
        {
            return wasLockedOut ? AuthFailureReason.LockedOut
                : isLockedOut ? AuthFailureReason.LockoutStarted : AuthFailureReason.WrongCode;
        }

        /// <summary>認可の失敗の行の目印（#654）</summary>
        public const string AuthorizationFailedMarker = "Authorization failed";

        /// <summary>認可の失敗の理由（行の `reason`）</summary>
        public static class AuthzFailureReason
        {
            /// <summary>サインインしていない</summary>
            public const string NotAuthenticated = "not_authenticated";
            /// <summary>サインインしているが、ロールが足りない</summary>
            public const string Forbidden = "forbidden";
            /// <summary>設定で、その画面を閉じている（ロックダウン）</summary>
            public const string LockedDown = "locked_down";
        }

        /// <summary>認可の失敗（管理画面のロールの不足など）を、OPERATION に 1 行で記録する（#654。OWASP ASVS 5.0.0 16.3.2）</summary>
        /// <param name="resource">求められた資源（要求のパス）</param>
        /// <param name="reason">理由（<see cref="AuthzFailureReason"/>）</param>
        /// <param name="principal">要求の利用者（サインインしていなければ、識別子の無いもの）</param>
        /// <remarks>
        /// 行は `Authorization failed [resource: …, reason: …, user: {Id}({名前}) / (unknown), from: {送信元}]`。
        /// **画面の応答は変えない**（呼び出し元は、これまでどおり断る）。
        /// </remarks>
        public static void MyAuthorizationFailureTrace(string resource, string reason, ClaimsPrincipal principal)
        {
            Claim id = principal == null ? null : principal.FindFirst(ClaimTypes.NameIdentifier);
            string userName = (principal == null || principal.Identity == null) ? null : principal.Identity.Name;
            string who = (id == null || string.IsNullOrEmpty(id.Value)) ? "(unknown)" : id.Value + "(" + userName + ")";

            Logging.MyOperationTrace(string.Format("{0} [resource: {1}, reason: {2}, user: {3}, from: {4}]",
                Logging.AuthorizationFailedMarker, LogSanitizer.Sanitize(resource ?? "", 256), reason, who,
                AuthFailureProvider.SourceIp()));
        }

        /// <summary>認証の失敗を、OPERATION に 1 行で記録する（#654）</summary>
        /// <param name="method">手段（<see cref="AuthMethod"/>）</param>
        /// <param name="reason">理由（<see cref="AuthFailureReason"/>）</param>
        /// <param name="userId">利用者の Id（利用者が居なければ null）</param>
        /// <param name="userName">利用者名（利用者が居なければ null）</param>
        /// <param name="entered">入れた利用者名・メアド（利用者が居ないときだけ書く。null なら書かない）</param>
        /// <param name="clientId">クライアント（ROPC のときだけ。null なら書かない）</param>
        /// <remarks>
        /// **OWASP ASVS 5.0.0 16.3.1 は、認証の操作の成功と失敗を記録することを求める**（L2）。
        /// **以前は成功（`has signed in.`）だけを書き、失敗とロックアウトは画面を返すだけだった**ので、
        /// 総当たり・パスワードの吹き付けが起きても、ログから気付けなかった。
        ///
        /// - 行：`Authentication failed [method: password, reason: wrong_password, user: {Id}({UserName}), from: {送信元}]`
        /// - **利用者が居ないときは、入れた値を 64 文字で切って書く**（`user: (unknown), entered: "…"`。人の判断。
        ///   狙われた名前が分からないと、吹き付けを見分けにくいため。誤って利用者名の欄にパスワードを入れたときは、
        ///   その先頭 64 文字まで残る）
        /// - **パスワード・コードの値は書かない**
        /// - **画面の応答は変えない**（居ない利用者と居る利用者を、画面では見分けさせない。#294・#570。ログでは見分ける）
        /// - 送信元は、レート制限・失敗の数えと同じ値（`AuthFailureProvider.SourceIp`）
        /// </remarks>
        public static void MyAuthenticationFailureTrace(
            string method, string reason, string userId, string userName, string entered, string clientId = null)
        {
            string who = string.IsNullOrEmpty(userId)
                ? "(unknown)" + (entered == null ? "" : ", entered: \"" + LogSanitizer.Sanitize(entered, 64) + "\"")
                : userId + "(" + userName + ")";

            Logging.MyOperationTrace(string.Format(
                "{0} [method: {1}, reason: {2}, user: {3}{4}, from: {5}]",
                Logging.AuthenticationFailedMarker, method, reason, who,
                string.IsNullOrEmpty(clientId) ? "" : ", client: " + LogSanitizer.Sanitize(clientId),
                AuthFailureProvider.SourceIp()));
        }

        #endregion

        /// <summary>エンドポイントが返したエラー応答を、OPERATION に記録する</summary>
        /// <param name="path">要求のパス</param>
        /// <param name="status">HTTP ステータス</param>
        /// <param name="err">error / error_description（無ければ null）</param>
        /// <param name="clientId">client_id（分からなければ空）</param>
        /// <remarks>
        /// **障害対応のため**（#294）。**以前はエラー応答を返すだけで記録していなかった**ので、
        /// 「どのクライアントが、どの口で、なぜ断られたか」を**ログから追えなかった。**
        /// **値は要求から来る**ので、`LogSanitizer` を通す（改行の注入・長すぎる値を防ぐ）。
        /// </remarks>
        public static void MyOperationTraceForErrorResponse(
            string path, int status, IDictionary<string, string> err, string clientId)
        {
            string error = null;
            string description = null;

            if (err != null)
            {
                err.TryGetValue(OAuth2AndOIDCConst.error, out error);
                err.TryGetValue(OAuth2AndOIDCConst.error_description, out description);
            }

            Logging.MyOperationTrace(string.Format(Resources.Diagnostics.LogErrorResponse,
                LogSanitizer.Sanitize(path), status, LogSanitizer.Sanitize(clientId),
                LogSanitizer.Sanitize(error), LogSanitizer.Sanitize(description, Const.LogDetailMaxLength)));
        }

        /// <summary>
        /// Basic 認証が**復号前の値**で通ったクライアントを、OPERATION に警告として記録する（#320）
        /// </summary>
        /// <param name="clientId">client_id（照合に通った値）</param>
        /// <remarks>
        /// **RFC 6749 §2.3.1 に従わず、符号化せずに送っているクライアントを見つけるため**である。
        /// **Open棟梁 4.0 で、復号前の値での照合を既定ではやめる**（OpenTouryo#645）ので、
        /// 上げる前に、そのクライアントに符号化を求める。
        ///
        /// | | |
        /// |---|---|
        /// | **秘密は出さない** | `client_id` だけ |
        /// | **要求ごとに出す** | 1 回だけにするには、クライアントごとの状態を全サーバで共有する必要がある。**数で、直していないことが分かる** |
        /// | **振る舞いは変えない** | 記録するだけ（通る・通らないは同じ） |
        ///
        /// **値は要求から来る**ので、`LogSanitizer` を通す。
        /// </remarks>
        public static void MyOperationTraceForRawBasicCredentials(string clientId)
        {
            Logging.MyOperationTrace(string.Format(Resources.Diagnostics.LogRawBasicCredentials,
                LogSanitizer.Sanitize(clientId)));
        }

        /// <summary>`ExceptionSummary` が書くスタックの長さの上限（文字。#637）</summary>
        public const int ExceptionStackMaxLength = 2048;

        /// <summary>
        /// 例外を、操作ログの 1 行に入る形に縮める（種類・`Message`・スタック。#637）
        /// </summary>
        /// <param name="ex">例外（null なら空文字）</param>
        /// <returns>`<種類>[ (inner: <内側の例外の種類>)]: <Message>[ [stack: <スタック>]]`</returns>
        /// <remarks>
        /// **まれにしか起きない例外は、起きたときのログだけが手掛かりになる。**
        /// **以前は `Message` だけを書いていた**ので、`NullReferenceException` などは、どこで起きたかを引けなかった（#636 の各版 1 行）。
        ///
        /// | | |
        /// |---|---|
        /// | **`Message`** | **要求の値が入りうる**ので、これまでと同じく `LogSanitizer` を通し、`Const.LogDetailMaxLength` で切る |
        /// | **スタック** | 改行を除くため `LogSanitizer` を通し、`ExceptionStackMaxLength` で切る（**要求の値は入らない**。組んだ機械のソースのパスは入りうる） |
        /// | **内側の例外** | 種類だけ（`Message` は書かない） |
        /// </remarks>
        public static string ExceptionSummary(Exception ex)
        {
            if (ex == null)
            {
                return "";
            }

            string summary = ex.GetType().FullName;

            if (ex.InnerException != null)
            {
                summary += " (inner: " + ex.InnerException.GetType().FullName + ")";
            }

            summary += ": " + LogSanitizer.Sanitize(ex.Message, Const.LogDetailMaxLength);

            //  **投げていない例外にはスタックが無い**（`LogSanitizer` は空を `(empty)` にするので、先に見る）。
            if (!string.IsNullOrEmpty(ex.StackTrace))
            {
                summary += " [stack: " + LogSanitizer.Sanitize(ex.StackTrace, Logging.ExceptionStackMaxLength) + "]";
            }

            return summary;
        }
        #endregion
        
        /// <summary>GetParametersString</summary>
        /// <param name="parameters">string[]</param>
        /// <returns>Parameters string</returns>
        public static string GetParametersString(ParameterInfo[] parameters)
        {
            string s = "";

            if (Config.IsDebug)
            {
                s += "(";
                for (int i = 0; i < parameters.Length; i++)
                {
                    s += parameters[i].Name + ", ";
                }
                if (s.Length >= 2)
                {
                    s = s.Substring(0, s.Length - 2);
                }
                s += ")";
            }

            return s;
        }
    }
}