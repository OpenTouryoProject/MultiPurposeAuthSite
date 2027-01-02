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
//* クラス名        ：Config
//* クラス日本語名  ：ASP.NET IdentityのConfigクラス（ライブラリ）の アカウント
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/23  玄人 幸道         新規（Config.cs から partial に分割。#294）
//*  2026/11/30  玄人 幸道         ID 連携の途中の状態の Cookie の名前を足した（#449）
//*  2026/11/30  玄人 幸道         サインインを待つ SAML2 の POST の要求の Cookie の名前を足した（#448）
//*  2026/12/17  玄人 幸道         Secure を強制する配備では、Cookie の名前に __Host- の接頭辞を付ける（PrefixedCookieName・CookieNamesArePrefixed。ASVS 5.0.0 3.3.1・3.3.3。#566）
//*  2026/12/18  玄人 幸道         CookieNamePrefix の説明に、Open棟梁 の SessionTimeOut は FxCookieNamePrefix で分けることを書いた（#577）
//*  2026/12/18  玄人 幸道         StretchCount を外した（パスワードのハッシュは PBKDF2 の固定の回数。#575）
//*  2026/12/18  玄人 幸道         サインインのセッションの絶対の上限 AuthCookieAbsoluteExpiresFromHours を足した（OWASP ASVS 5.0.0 7.3.2。#568）
//*  2026/12/19  玄人 幸道         使わせないパスワードの設定 PasswordDenyListFilePath・PasswordContextWords を足した（OWASP ASVS 5.0.0 6.2.4・6.2.11・6.2.12。#567）
//*  2026/12/19  玄人 幸道         2FA を求める利用者の設定 RequireTwoFactorFor を足した（OWASP ASVS 5.0.0 6.3.3。#569）
//*  2026/12/20  玄人 幸道         STS 専用モードの外のストアの実装の設定 ExternalUserDirectoryType を足した（#595）
//*  2026/12/21  玄人 幸道         1 人の利用者が同時に持てるサインインのセッションの数 MaxConcurrentSessionsPerUser を足した（OWASP ASVS 5.0.0 7.1.2。#579）
//*  2026/12/30  玄人 幸道         EnableSignupProcess が閉じるもの（画面と外部ログイン。ID 連携は閉じない）を説明に書いた（#628）
//*  2026/12/31  玄人 幸道         利用者の一括取り込みの行の数の上限（UsersImportMaxRows）を足した（#640）
//*  2026/12/31  玄人 幸道         ExternalUserDirectoryType の説明に、net10.0 で bin の DLL を読む方法を書いた（#643）
//*  2027/01/02  玄人 幸道         UserStoreSecretPassword の説明に、SigningPfxPassword の列と値の前提を足した（#649）
//**********************************************************************************

#if NETCORE
using MultiPurposeAuthSite.Extensions.FIDO;
#endif

using System;
using System.Globalization;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Util;

/// <summary>MultiPurposeAuthSite.Co</summary>
namespace MultiPurposeAuthSite.Co
{
    /// <summary>Config（アカウント）</summary>
    public partial class Config
    {
        #region 事前登録ユーザ（Admin, Test）

        /// <summary>AdministratorUID</summary>
        public static string AdministratorUID
        {
            get
            {
                return GetConfigParameter.GetConfigValue("AdministratorUID");
            }
        }

        /// <summary>AdministratorPWD</summary>
        public static string AdministratorPWD
        {
            get
            {
                return GetConfigParameter.GetConfigValue("AdministratorPWD");
            }
        }

        /// <summary>TestUserPWD</summary>
        public static string TestUserPWD
        {
            get
            {
                return GetConfigParameter.GetConfigValue("TestUserPWD");
            }
        }

        /// <summary>TestUserSuffix（テスト利用者の名前に付ける接尾辞。#260）</summary>
        /// <remarks>
        /// **空なら従来どおり**（`super_tanaka` / `tanaka`）。
        ///
        /// **なぜ要るか。** E2E は **net48 版と net10.0 版を同時に立てて、同じケースを両方に流す。**
        /// **DB ストアでは 1 つの DB を共有する**ので、
        /// **両サイトが同じテスト利用者の属性（`DeviceToken` / `UnstructuredData`）を
        /// 書き換え合って、間欠で落ちていた。**
        ///
        /// **サイトごとに違う接尾辞を与えると、テスト利用者が分かれる**（`_core` / `_netfx`）。
        /// **`mem` では各サイトが自前のストアを持つので、以前から起きていない。**
        ///
        /// **製品の既定は空である。** 接尾辞を与えるのは `test.ps1` だけ。
        /// </remarks>
        public static string TestUserSuffix
        {
            get
            {
                return GetConfigParameter.GetConfigValue("TestUserSuffix") ?? "";
            }
        }

        #endregion

        #region サインアップ・ユーザ名

        /// <summary>
        /// ユーザ名検証（アルファベットと数値のみ）
        /// </summary>
        public static bool AllowOnlyAlphanumericUserNames
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("AllowOnlyAlphanumericUserNames"));
            }
        }

        /// <summary>
        /// 約款画面を表示するかどうか
        /// </summary>
        public static bool DisplayAgreementScreen
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("DisplayAgreementScreen"));
            }
        }

        /// <summary>
        /// 約款画面などに表示するテキスト・ファイルのフォルダ
        /// </summary>
        public static string ContentOfLetterFilePath
        {
            get
            {
                return GetConfigParameter.GetConfigValue("ContentOfLetterFilePath");
            }
        }

        /// <summary>
        /// EmailConfirmationリンクの有効期限
        /// </summary>
        public static TimeSpan EmailConfirmationTokenLifespanFromHours
        {
            get
            {
                return TimeSpan.FromHours(Double.Parse(GetConfigParameter.GetConfigValue("EmailConfirmationTokenLifespanFromHours")));
            }
        }

        /// <summary>
        /// ユーザ名の編集許可
        /// </summary>
        public static bool AllowEditingUserName
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("AllowEditingUserName"));
            }
        }

        /// <summary>
        /// パスワード入力を要求（ユーザ名の編集許可時）
        /// </summary>
        public static bool RequirePasswordInEditingUserNameAndEmail
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("RequirePasswordInEditingUserNameAndEmail"));
            }
        }

        #endregion

        #region パスワード

        /// <summary>
        /// パスワード検証（長さ）
        /// </summary>
        public static int RequiredLength
        {
            get
            {
                return Convert.ToInt32(GetConfigParameter.GetConfigValue("RequiredLength"));
            }
        }

        /// <summary>
        /// パスワード検証（記号の要求）
        /// </summary>
        public static bool RequireNonLetterOrDigit
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("RequireNonLetterOrDigit"));
            }
        }

        /// <summary>
        /// パスワード検証（数値の要求）
        /// </summary>
        public static bool RequireDigit
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("RequireDigit"));
            }
        }

        /// <summary>
        /// パスワード検証（小文字の要求）
        /// </summary>
        public static bool RequireLowercase
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("RequireLowercase"));
            }
        }

        /// <summary>
        /// パスワード検証（大文字の要求）
        /// </summary>
        public static bool RequireUppercase
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("RequireUppercase"));
            }
        }

        /// <summary>
        /// 配備が足す、使わせないパスワードの一覧のファイル（1 行 1 件の UTF-8。無ければ同梱の一覧だけ。#567）
        /// </summary>
        /// <remarks>漏えいしたパスワードの一覧などを置ける（ASVS 5.0.0 6.2.12）。**読めなければ、ログに書き、同梱の一覧だけで続ける。**</remarks>
        public static string PasswordDenyListFilePath
        {
            get
            {
                return GetConfigParameter.GetConfigValue("PasswordDenyListFilePath");
            }
        }

        /// <summary>
        /// パスワードに含ませない、文脈に固有の語（`,` 区切り。組織名・製品名など。無ければ利用者名・メアドだけ。#567）
        /// </summary>
        /// <remarks>ASVS 5.0.0 6.1.2・6.2.11。**4 文字に満たない語は使わない**（`PasswordDenyList.MinContextWordLength`）。</remarks>
        public static string PasswordContextWords
        {
            get
            {
                return GetConfigParameter.GetConfigValue("PasswordContextWords");
            }
        }

        #endregion

        #region ロックアウト

        /// <summary>
        /// ユーザ ロックアウトの有効と無効
        /// </summary>
        public static bool UserLockoutEnabledByDefault
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("UserLockoutEnabledByDefault"));
            }
        }

        /// <summary>
        /// ユーザ ロックアウトの期間
        /// </summary>
        public static TimeSpan DefaultAccountLockoutTimeSpanFromSeconds
        {
            get
            {
                return TimeSpan.FromSeconds(Double.Parse(GetConfigParameter.GetConfigValue("DefaultAccountLockoutTimeSpanFromSeconds")));
            }
        }

        /// <summary>
        /// ユーザ ロックアウトされるまでのサインインの失敗回数
        /// </summary>
        public static int MaxFailedAccessAttemptsBeforeLockout
        {
            get
            {
                return Convert.ToInt32(GetConfigParameter.GetConfigValue("MaxFailedAccessAttemptsBeforeLockout"));
            }
        }

        #endregion

        #region SetするCookie名

        /// <summary>
        /// このサイト自身が書く Cookie の名前に付ける接頭辞（#255）
        /// </summary>
        /// <remarks>
        /// **空なら、従来どおり接頭辞なし。**
        ///
        /// **同じホストに 2 つ立てるときだけ指定する。**
        /// **Cookie のスコープにポートは入らない**（RFC 6265 §8.5）ので、
        /// `localhost:44300` と `localhost:44301` は **Cookie を共有し、上書きし合う。**
        ///
        /// **名前を決められる Cookie すべてに掛かる。**
        /// **名前そのものは下の設定で決め、この設定は「どの配備か」を表す**（役割が違う）。
        ///
        /// | Cookie | 名前の決め方 |
        /// |---|---|
        /// | 認証・外部ログイン・2FA（Identity の 4 スキーム） | <see cref="AuthCookieName"/>、または枠組みの既定 |
        /// | セッション | `sessionState:SessionCookieName` |
        /// | `auth_time` / `re_auth_at` / `op_session` | このクラスの定数 |
        /// | TempData・AntiForgery | 枠組みの既定 |
        /// | 自己テストの途中の値（`test_*`）・プッシュの 2FA の試み | `Const`・`TwoFactorPushProvider` の定数 |
        ///
        /// **`Secure` を強制する配備（<see cref="CookieSecureRequired"/>）では、さらに先頭に `__Host-` が付く**（#566。<see cref="PrefixedCookieName"/>）。
        ///
        /// **外部ログインの Cookie も要る。** **ID フェデレーションの途中で使う**ので、
        /// ここが混ざると連携が壊れる（サインインの Cookie だけでは足りない）。
        ///
        /// **Open棟梁 が書く `SessionTimeOut` には掛からない**（名前は Open棟梁 の部品が決める）。
        /// 分けるなら Open棟梁 の設定 `FxCookieNamePrefix` を使う（雛形は `__Host-`。`container/E2E` は `__Host-upstream_` など。#577）。
        /// 雛形は `FxSessionTimeOutCheck` を `off` にしているため、**いまは読まれない。**
        ///
        /// **net48 版のセッション Cookie は対象外**
        /// （ASP.NET のもので、`system.web/sessionState` の `cookieName` で決まる。**`__Host-` も、そこに書いてある**。#566）。
        /// </remarks>
        public static string CookieNamePrefix
        {
            get
            {
                return GetConfigParameter.GetConfigValue("CookieNamePrefix");
            }
        }

        /// <summary>Cookie の名前に接頭辞を付ける（#255）</summary>
        /// <param name="name">元の名前</param>
        /// <returns>接頭辞を付けた名前（接頭辞が空なら、元のまま）</returns>
        /// <remarks>
        /// **先頭が `.` なら、その後ろに差し込む。**
        ///
        /// | 元の名前 | 付けた後（接頭辞が `upstream_`） |
        /// |---|---|
        /// | `auth_time` | `upstream_auth_time` |
        /// | `.MultiPurposeAuthSite` | `.upstream_MultiPurposeAuthSite` |
        /// | `.AspNetCore.Mvc.CookieTempDataProvider` | `.upstream_AspNetCore.Mvc.CookieTempDataProvider` |
        ///
        /// **先頭の `.` は「ホスト専用（host-only）」を表す慣習**で、
        /// **枠組みが付けた `.` を潰さない**ため、後ろへ入れる。
        /// **見た目も揃う**（どの Cookie も `.` の直後に接頭辞が来る）。
        ///
        /// **`Secure` を強制する配備（<see cref="CookieSecureRequired"/>）では、その前に `__Host-` を付ける**（#566。OWASP ASVS 5.0.0 3.3.1・3.3.3）。
        /// `auth_time` → `__Host-upstream_auth_time`、`.AspNetCore.Identity.Application` → `__Host-.upstream_AspNetCore.Identity.Application`。
        /// **`__Host-` は名前の先頭でなければ効かない**ので、`.` の後ろではなく、いちばん前に付ける。
        /// **ブラウザは、`Secure` 付き・`Path=/`・`Domain` なしの Cookie だけを受け付ける**（RFC 6265bis §4.1.3.2）ので、書く側は `Path=/` にそろえる。
        /// **ポートは Cookie の範囲に入らない**ので、`CookieNamePrefix` は `__Host-` を付けても要る。
        /// </remarks>
        public static string PrefixedCookieName(string name)
        {
            if (string.IsNullOrEmpty(name))
            {
                return name;
            }

            string prefix = Config.CookieNamePrefix;
            string prefixed = name;

            if (!string.IsNullOrEmpty(prefix))
            {
                prefixed = name.StartsWith(".") ? "." + prefix + name.Substring(1) : prefix + name;
            }

            if (Config.CookieSecureRequired && !prefixed.StartsWith(Config.HostCookiePrefix, StringComparison.Ordinal))
            {
                prefixed = Config.HostCookiePrefix + prefixed;
            }

            return prefixed;
        }

        /// <summary>`Secure` を強制する配備で、Cookie の名前の先頭に付ける接頭辞（#566）</summary>
        public const string HostCookiePrefix = "__Host-";

        /// <summary>
        /// 枠組みが名前を決める Cookie（認証・AntiForgery・TempData）に、<see cref="PrefixedCookieName"/> を掛ける必要があるか（#566）
        /// </summary>
        /// <remarks>
        /// **`CookieNamePrefix` が在るか、`Secure` を強制する配備（`__Host-` を付ける）なら true。**
        /// **どちらも無ければ、枠組みの既定の名前のまま**（従来どおり）。
        /// </remarks>
        public static bool CookieNamesArePrefixed
        {
            get
            {
                return !string.IsNullOrEmpty(Config.CookieNamePrefix) || Config.CookieSecureRequired;
            }
        }

        /// <summary>
        /// 前回の認証時刻を保存する Cookie の名前（#247 / #255）
        /// </summary>
        /// <remarks>**`max_age` の判定に使う。** 中身は W3C 形式の時刻。</remarks>
        public static string AuthTimeCookieName
        {
            get
            {
                return Config.PrefixedCookieName(OAuth2AndOIDCConst.auth_time);
            }
        }

        /// <summary>
        /// 再認証を求めた時刻を保存する Cookie の名前（#247 / #255）
        /// </summary>
        /// <remarks>**繰り返しを防ぐための印。** 判定は <see cref="AuthTimeCookieName"/> と対で行う。</remarks>
        public static string ReAuthenticatedAtCookieName
        {
            get
            {
                return Config.PrefixedCookieName(Const.ReAuthenticatedAt);
            }
        }

        /// <summary>
        /// OP のセッションの識別子を保存する Cookie の名前（#310 の段階 1）
        /// </summary>
        /// <remarks>
        /// **`sid` の台帳（`SessionClientProvider`）を引く鍵**である。
        /// **中身は guid** で、**サインインで作り、サインアウトで消す。**
        ///
        /// **セッション Cookie である**（期限を付けない） — **ブラウザを閉じれば終わる。**
        /// **認証 Cookie が「次回から自動的にサインイン」で残っていても、
        /// この Cookie が無ければ別のセッションとして扱う**（**新しい `sid` になる**）。
        /// </remarks>
        public static string OpSessionCookieName
        {
            get
            {
                return Config.PrefixedCookieName(Const.OpSession);
            }
        }

        /// <summary>
        /// ID 連携の途中の状態を入れる Cookie の名前（#449）
        /// </summary>
        /// <remarks>
        /// **上流からの戻り（別のサイトからの POST）でも送られるよう、`SameSite=None; Secure` で書く**
        /// （セッションの Cookie は送られない。`IdFederationStateCookie`）。
        /// </remarks>
        public static string IdFederationStateCookieName
        {
            get
            {
                return Config.PrefixedCookieName(Const.IdFederationState);
            }
        }

        /// <summary>
        /// サインインを待つ SAML2 の POST の要求を入れる Cookie の名前（#448）
        /// </summary>
        /// <remarks>**中身は `Saml2PendingRequestCookie` で包む。**</remarks>
        public static string Saml2PendingRequestCookieName
        {
            get
            {
                return Config.PrefixedCookieName(Const.Saml2PendingRequest);
            }
        }

        #endregion

        #region Cookie 認証チケット

        /// <summary>
        /// Cookie認証チケットの名前（#250 の段階 4）
        /// </summary>
        /// <remarks>
        /// **空なら、そのプラットフォームの既定のまま**（従来どおり）。
        ///   net10.0 版 : `.AspNetCore.Identity.Application`
        ///   net48 版   : `.AspNet.ApplicationCookie`
        ///
        /// **同じホストに 2 つ立てるときだけ指定する。**
        /// **Cookie のスコープにポートは入らない**（RFC 6265 §8.5）ので、
        /// `localhost:44300` と `localhost:44301` は **Cookie を共有する。**
        /// 名前が同じだと、**後にサインインした側が相手の Cookie を上書きし、
        /// 相手は復号できずサインアウトする。**
        ///
        /// **パスが違っても解決しない。** 仮想ディレクトリ配下（`/MultiPurposeAuthSite`）と
        /// root で **同名・別パスの Cookie が 2 つ並び**、どちらが読まれるかは決まらない。
        ///
        /// **ID フェデレーションは「上流にサインイン → 下流がサインイン」**なので、
        /// **この経路を通るたびに、どちらかが必ず切れる**（#250 の段階 4 で実測）。
        /// </remarks>
        public static string AuthCookieName
        {
            get
            {
                return GetConfigParameter.GetConfigValue("AuthCookieName");
            }
        }

        /// <summary>
        /// Cookie認証チケットの有効期限
        /// </summary>
        public static TimeSpan AuthCookieExpiresFromHours
        {
            get
            {
                return TimeSpan.FromHours(Double.Parse(GetConfigParameter.GetConfigValue("AuthCookieExpiresFromHours")));
            }
        }

        /// <summary>
        /// サインインのセッションの絶対の上限（時間。#568）
        /// </summary>
        /// <remarks>
        /// **サインインしてから、この時間を過ぎたら、使い続けていても（スライドしていても）サインインし直させる**（OWASP ASVS 5.0.0 7.3.2）。
        /// **管理画面の再サインインでは延びない**（`SessionLifetime`）。
        /// **無い・読めない・0 以下なら 720 時間（30 日）**（外す設定は作らない）。**小数を書ける**（E2E の `-ShortLifetimes` は数秒にする）。
        /// </remarks>
        public static TimeSpan AuthCookieAbsoluteExpiresFromHours
        {
            get
            {
                return Config.ParseAuthCookieAbsoluteExpiresFromHours(
                    GetConfigParameter.GetConfigValue("AuthCookieAbsoluteExpiresFromHours"));
            }
        }

        /// <summary>`AuthCookieAbsoluteExpiresFromHours` の値を読む（#568）</summary>
        /// <param name="value">設定の値</param>
        /// <returns>上限（無い・読めない・0 以下・10 年を超えるなら 720 時間）</returns>
        public static TimeSpan ParseAuthCookieAbsoluteExpiresFromHours(string value)
        {
            double hours;

            if (!string.IsNullOrEmpty(value)
                && Double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out hours)
                && 0 < hours && hours <= 24 * 365 * 10)
            {
                return TimeSpan.FromHours(hours);
            }

            return TimeSpan.FromHours(720);
        }

        /// <summary>
        /// 1 人の利用者が同時に持てるサインインのセッションの数（#579）
        /// </summary>
        /// <remarks>
        /// **超えたサインインでは、最後に使った時刻が最も古いセッションを終える**（新しいサインインは断らない。断ると、乗っ取った側が上限まで埋めて、正規の利用者を締め出せる）。
        /// **0（雛形）・無い・読めない・負なら、上限なし**（OWASP ASVS 5.0.0 7.1.2 は、数と超えたときの扱いを決めて書くことを求める。`13_CONFIGURATION.md`）。
        /// 数えるのは、記録（`UserSessionProvider`）のうち、いまの SecurityStamp で作ったものだけ。
        /// </remarks>
        public static int MaxConcurrentSessionsPerUser
        {
            get
            {
                return Config.ParseMaxConcurrentSessionsPerUser(
                    GetConfigParameter.GetConfigValue("MaxConcurrentSessionsPerUser"));
            }
        }

        /// <summary>`MaxConcurrentSessionsPerUser` の値を読む（#579）</summary>
        /// <param name="value">設定の値</param>
        /// <returns>上限（無い・読めない・0 以下なら 0 ＝ 上限なし）</returns>
        public static int ParseMaxConcurrentSessionsPerUser(string value)
        {
            int count;

            if (!string.IsNullOrEmpty(value)
                && int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out count)
                && 0 < count)
            {
                return count;
            }

            return 0;
        }

        /// <summary>
        /// Cookie認証チケットのSliding（再発行）機能
        /// </summary>
        public static bool AuthCookieSlidingExpiration
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("AuthCookieSlidingExpiration"));
            }
        }

        /// <summary>
        /// SecurityStampの検証間隔
        /// </summary>
        public static TimeSpan SecurityStampValidateIntervalFromSeconds
        {
            get
            {
                return TimeSpan.FromSeconds(Double.Parse(GetConfigParameter.GetConfigValue("SecurityStampValidateIntervalFromSeconds")));
            }
        }

        #endregion

        #region 2 要素認証 (2FA)

        /// <summary>
        /// 2FA:TwoFactorAuthentication
        /// </summary>
        public static bool TwoFactorEnabled
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("TwoFactorEnabled"));
            }
        }

        /// <summary>
        /// 2FA を求める利用者（#569。OWASP ASVS 5.0.0 6.3.3）
        /// </summary>
        /// <remarks>
        /// | 値 | |
        /// |---|---|
        /// | **`none`（または未設定・空）** | **求めない**（従来どおり。利用者が自分で 2FA を有効にする） |
        /// | `admin` | ロール `SystemAdmin`・`Admin` の利用者に求める |
        /// | `all` | すべての利用者に求める |
        /// | **それ以外（綴りの誤りなど）** | **`all` として扱う**（セキュリティの設定なので、誤りで求めなくならないように倒す） |
        ///
        /// **求められた利用者が 2FA を有効にしていなければ、サインインの後、2FA を有効にするまで管理画面の 2FA の設定と
        /// サインアウトのほかへ進めない**（`TwoFactorRequirement`）。**パスキーでサインインしたセッションは、多要素として扱う。**
        /// **ROPC（`grant_type=password`）は、求められた利用者を断る**（2FA を行えない）。
        /// </remarks>
        public static TwoFactorRequirementScope RequireTwoFactorFor
        {
            get
            {
                string value = (GetConfigParameter.GetConfigValue("RequireTwoFactorFor") ?? "").Trim();

                if (value.Length == 0 || string.Equals(value, "none", StringComparison.OrdinalIgnoreCase))
                {
                    return TwoFactorRequirementScope.None;
                }
                else if (string.Equals(value, "admin", StringComparison.OrdinalIgnoreCase))
                {
                    return TwoFactorRequirementScope.Admin;
                }
                else
                {
                    return TwoFactorRequirementScope.All;
                }
            }
        }

        /// <summary>
        /// 2FAのCookieの有効期限
        /// </summary>
        public static TimeSpan TwoFactorCookieExpiresFromHours
        {
            get
            {
                return TimeSpan.FromHours(Double.Parse(GetConfigParameter.GetConfigValue("TwoFactorCookieExpiresFromHours")));
            }
        }

        #endregion

        #region FIDO

#if NETCORE

        /// <summary>
        /// FIDOServerMode
        /// </summary>
        /// <remarks>
        /// **net10.0 版だけの設定**（#137）。
        /// **`Fido2` は 2.0.2 を最後に `netstandard2.0` を落としている**ので、
        /// **net48 版では WebAuthn を支えられない。**
        /// **設定キーも net48 版の `_app.config` から落としてある。**
        /// </remarks>
        public static EnumFidoType FIDOServerMode
        {
            get
            {
                // **キーが無ければ null が返る**ので、null 合流で受ける（#256 と同じ）。
                string temp = GetConfigParameter.GetConfigValue("FIDOServerMode");
                switch ((temp ?? "").ToLower())
                {
                    case "webauthn":
                        return EnumFidoType.WebAuthn;
                    default:
                        return EnumFidoType.None;
                }
            }
        }
#endif

        #endregion

        #region 属性編集の可否

        /// <summary>
        /// CanEditEmail
        /// </summary>
        public static bool CanEditEmail
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("CanEditEmail"));
            }
        }

        /// <summary>
        /// CanEditPhone
        /// </summary>
        public static bool CanEditPhone
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("CanEditPhone"));
            }
        }

        /// <summary>
        /// CanEdit2FA
        /// </summary>
        public static bool CanEdit2FA
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("CanEdit2FA"));
            }
        }

        /// <summary>
        /// CanEditUnstructuredData
        /// </summary>
        public static bool CanEditUnstructuredData
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("CanEditUnstructuredData"));
            }
        }

        /// <summary>
        /// CanEditSaml2OAuth2Data
        /// </summary>
        public static bool CanEditSaml2OAuth2Data
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("CanEditSaml2OAuth2Data"));
            }
        }        

        /// <summary>
        /// CanUseGdprFunction
        /// </summary>
        public static bool CanUseGdprFunction
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("CanUseGdprFunction"));
            }
        }

        /// <summary>
        /// CanEditExtLogin
        /// </summary>
        public static bool CanEditExtLogin
        {
            get
            {
                return
                    Config.MicrosoftAccountAuthentication
                    || Config.GoogleAuthentication
                    || Config.FacebookAuthentication;
            }
        }

        #endregion

        #region 機能ロックダウン（STS 専用モード）・管理画面

        /// <summary>
        /// EnableSignupProcess
        /// </summary>
        /// <remarks>
        /// **false が閉じるのは、サインアップの画面と、外部ログインで初めての利用者を作ること**（#628。`AccountLink.MayCreateUserOnExternalSignIn`）。
        /// **ID 連携（上流の OP・IdP）で初めての利用者を作ることは、閉じない**（13_CONFIGURATION.md の 11 節）。
        /// </remarks>
        public static bool EnableSignupProcess
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("EnableSignupProcess"));
            }
        }

        /// <summary>
        /// EnableEditingOfUserAttribute
        /// </summary>
        public static bool EnableEditingOfUserAttribute
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("EnableEditingOfUserAttribute"));
            }
        }

        /// <summary>
        /// EnableAdministrationOfUsersAndRoles
        /// </summary>
        public static bool EnableAdministrationOfUsersAndRoles
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("EnableAdministrationOfUsersAndRoles"));
            }
        }

        /// <summary>
        /// 利用者の一括取り込み（`/UsersAdmin/Import`）で、一度に取り込む行の数の上限（#640）
        /// </summary>
        /// <remarks>
        /// **未設定・読めない値・0 以下なら 1000**（`UserImport.DefaultMaxRows`）。**超えたら、何も作らない。**
        /// 1 つの要求で作る利用者の数を抑え、要求の時間と、操作の誤りの影響を限る。
        /// </remarks>
        public static int UsersImportMaxRows
        {
            get
            {
                int rows = 0;

                return int.TryParse(GetConfigParameter.GetConfigValue("UsersImportMaxRows") ?? "", out rows) && 0 < rows
                    ? rows : MultiPurposeAuthSite.Util.IdP.UserImport.DefaultMaxRows;
            }
        }

        /// <summary>
        /// STS 専用モードで、利用者を引く外のストアの実装（型のアセンブリ修飾名。#595）
        /// </summary>
        /// <remarks>
        /// **空（既定）なら、設定の管理者だけを返す既定の実装 `AdministratorUserDirectory`**（雛形のテスト用）。
        /// **LDAP などを引く実装を、`IExternalUserDirectory` を実装して作り、DLL をサイトの bin に置いて、ここに型の名前を書く**（レイトバインド。`ExternalUserDirectory`）。
        /// **net10.0 では、実装を `dotnet publish` した出力（実装の DLL・その `deps.json`・依存の DLL・`runtimes` のフォルダ）を、サイトの bin に写す**
        /// （サイトの `deps.json` に載らない DLL は、bin から読む。#643。依存は、サイトが持たないものだけを、実装の `deps.json` か bin から引く）。
        /// **アセンブリ名は英数字と `.`・`_`・`-` だけ**（bin の外を読ませない）。
        /// **読めない型なら、起動で止める。** **STS 専用モードでなければ使わない。**
        /// </remarks>
        public static string ExternalUserDirectoryType
        {
            get
            {
                return (GetConfigParameter.GetConfigValue("ExternalUserDirectoryType") ?? "").Trim();
            }
        }

        /// <summary>
        /// ユーザ一覧の件数
        /// </summary>
        public static int UserListCount
        {
            get
            {
                return Convert.ToInt32(GetConfigParameter.GetConfigValue("UserListCount"));
            }
        }

        #endregion

        #region user store の秘密（#297）

        /// <summary>
        /// user store に入る秘密を暗号化する鍵（パスワード）
        /// </summary>
        /// <remarks>
        /// **空なら暗号化しない**（平文のまま入る ＝ 従来どおり）。
        ///
        /// **対象は「元に戻せる形でなければならない秘密」**である（#297）。
        ///
        /// | 表 | 列 |
        /// |---|---|
        /// | `Saml2OAuth2Data` | `ClientSecret`（**クライアント認証で照合し、画面で再表示する**） |
        /// | `IdFederationUpstreams` | `ClientSecret`（**上流へ送る**） |
        /// | `IdFederationUpstreams` | `SigningPfxPassword`（**`.pfx` を開くために使う**。#292 の段階 4-b） |
        ///
        /// **値は、暗号論的な乱数で作った 128 ビット以上（base64 で 22 文字以上）にし、配備ごとに別の値にする**（#649）。
        /// **鍵は PBKDF2 で導くが、守りの強さはこの値の推測されにくさで決まる**（クライアントの秘密の列は、導出の salt が固定。#646）。
        /// **値を替えると、それまでに暗号化した行を読めなくなる。**
        /// 本番らしい構成（`mem` でないストア）で、空・短い・雛形の値なら、起動時に警告する（`ProductionCheck.ServerSecretWarnings`）。
        ///
        /// **`DataProtectionKeyPath`（#251）とは別物**である
        /// （あちらは Cookie とトークンの保護で、**枠組みが使う**）。
        ///
        /// **設定ファイルの秘密は平文のまま**である。
        /// **ここで守るのは「DB を見られたとき」**であり、
        /// **設定ファイルを見られたら、この鍵も読める**（そこはファイルの権限で守る）。
        ///
        /// **本番では、設定ファイルに直接書かないこと**（環境変数・秘密の管理機構から渡す）。
        /// </remarks>
        public static string UserStoreSecretPassword
        {
            get
            {
                return GetConfigParameter.GetConfigValue("UserStoreSecretPassword");
            }
        }

        #endregion
    }

    /// <summary>2FA を求める利用者の範囲（`Config.RequireTwoFactorFor`。#569）</summary>
    public enum TwoFactorRequirementScope
    {
        /// <summary>求めない</summary>
        None,
        /// <summary>管理者（SystemAdmin・Admin）に求める</summary>
        Admin,
        /// <summary>すべての利用者に求める</summary>
        All
    }
}