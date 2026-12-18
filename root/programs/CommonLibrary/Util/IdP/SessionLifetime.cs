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
//* クラス名        ：SessionLifetime
//* クラス日本語名  ：サインインのセッションの絶対の上限
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規（#568）
//*  2026/12/18  玄人 幸道         時刻を持たないチケットで管理画面の再サインインをしても、チケットを出した時刻を引き継ぐ（CarryOver）ようにした（#568 の別モデルのレビュー）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Globalization;

/// <summary>MultiPurposeAuthSite.Util.IdP</summary>
namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// サインインのセッションの絶対の上限（OWASP ASVS 5.0.0 7.3.2。#568）。
    /// </summary>
    /// <remarks>
    /// **認証 Cookie は、使い続けると延びる（スライド。`AuthCookieSlidingExpiration`）**ので、**以前は、使い続ける限り、いつまでもサインインしたままだった**。
    /// **サインインした時刻を、認証のチケットのプロパティ（`AuthenticationProperties` の項目）に入れ、要求のたびに、そこから数えて上限を過ぎたら断る。**
    ///
    /// - **チケットのプロパティは、スライドの再発行と、SecurityStamp の確かめの作り直しで引き継がれる**（時刻は延びない）
    /// - **管理画面の再サインイン（`ReSignInAsync`）は、資格情報を確かめずにチケットを作り直す**ので、いまの時刻を引き継ぐ（`CarryOverKey`。引き継がないと、管理画面の操作で上限が延びる）
    /// - **時刻を持たないチケット**（#568 の前に出したもの）は、**チケットを出した時刻**（スライドで新しくなる）から数え、その時刻を書き込む
    /// - **`auth_time` の Cookie は使わない**（認証 Cookie と別の Cookie で、利用者に結び付いていない。写した認証 Cookie と、自分の新しい `auth_time` の Cookie を組み合わせられる）
    /// - **net10.0・net48 のどちらの部品の型にも依らない**（項目は `IDictionary&lt;string, string&gt;`。呼び出しはサイトの起動の設定）
    /// </remarks>
    public static class SessionLifetime
    {
        /// <summary>チケットのプロパティの、サインインした時刻（UNIX 秒）の項目の名前</summary>
        public const string SignedInAtKey = ".mpas.signed_in_at";

        /// <summary>
        /// 要求の中で、再サインインに引き継ぐ時刻を置く名前（net10.0 は `HttpContext.Items`、net48 は OWIN の環境）
        /// </summary>
        public const string CarryOverKey = "mpas.session.carry_over_signed_in_at";

        /// <summary>時刻を、項目の値にする</summary>
        /// <param name="time">時刻</param>
        /// <returns>UNIX 秒の文字列</returns>
        public static string Format(DateTimeOffset time)
        {
            return time.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        }

        /// <summary>項目の値を、時刻にする</summary>
        /// <param name="value">UNIX 秒の文字列</param>
        /// <returns>時刻（読めなければ null）</returns>
        public static DateTimeOffset? Parse(string value)
        {
            long seconds;

            if (!string.IsNullOrEmpty(value)
                && long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out seconds)
                && seconds <= 253402300799L)
            {
                return DateTimeOffset.FromUnixTimeSeconds(seconds);
            }

            return null;
        }

        /// <summary>
        /// サインインするとき（チケットを作るとき）に、プロパティに書く時刻を決める。
        /// </summary>
        /// <param name="items">チケットのプロパティの項目</param>
        /// <param name="carriedOver">再サインインに引き継ぐ時刻（無ければ null）</param>
        /// <param name="now">いまの時刻</param>
        /// <remarks>
        /// **引き継ぐ時刻が在れば、それにする**（管理画面の再サインイン）。
        /// **プロパティに既に在れば、そのまま**（SecurityStamp の確かめの作り直し（net48）・`RefreshSignInAsync`（net10.0）は、いまのプロパティでサインインし直す）。
        /// **どちらも無ければ、いま**（資格情報を確かめたサインイン。プロパティは新しく作られる）。
        /// </remarks>
        public static void OnSigningIn(IDictionary<string, string> items, string carriedOver, DateTimeOffset now)
        {
            if (items == null)
            {
                return;
            }

            if (SessionLifetime.Parse(carriedOver).HasValue)
            {
                items[SignedInAtKey] = carriedOver;
            }
            else if (!(items.ContainsKey(SignedInAtKey) && SessionLifetime.Parse(items[SignedInAtKey]).HasValue))
            {
                items[SignedInAtKey] = SessionLifetime.Format(now);
            }
        }

        /// <summary>
        /// 資格情報を確かめずにサインインし直す（管理画面の `ReSignInAsync`）とき、引き継ぐ時刻を決める。
        /// </summary>
        /// <param name="items">いまのチケットのプロパティの項目（無ければ null）</param>
        /// <param name="issuedUtc">いまのチケットを出した時刻（無ければ null）</param>
        /// <returns>引き継ぐ時刻（決められなければ null。そのときはサインインのときの「いま」になる）</returns>
        /// <remarks>
        /// **時刻を持たない、#568 の前に出したチケットは、`IsExpired` と同じく、チケットを出した時刻にする。**
        /// 無しで渡すと、サインインし直した時刻から数え直し、資格情報を確かめていないのに上限が延びる（#568 の別モデルのレビュー）。
        /// </remarks>
        public static string CarryOver(IDictionary<string, string> items, DateTimeOffset? issuedUtc)
        {
            string value;
            if (items != null && items.TryGetValue(SignedInAtKey, out value) && SessionLifetime.Parse(value).HasValue)
            {
                return value;
            }

            return issuedUtc.HasValue ? SessionLifetime.Format(issuedUtc.Value) : null;
        }

        /// <summary>
        /// 要求のたびに、チケットが絶対の上限を過ぎていないかを決める。
        /// </summary>
        /// <param name="items">チケットのプロパティの項目</param>
        /// <param name="issuedUtc">チケットを出した時刻（無ければ null）</param>
        /// <param name="now">いまの時刻</param>
        /// <param name="limit">絶対の上限（`AuthCookieAbsoluteExpiresFromHours`）</param>
        /// <param name="written">時刻を持たないチケットに、時刻を書き込んだら true（チケットを出し直す）</param>
        /// <returns>上限を過ぎていれば true（断る）</returns>
        public static bool IsExpired(IDictionary<string, string> items,
            DateTimeOffset? issuedUtc, DateTimeOffset now, TimeSpan limit, out bool written)
        {
            written = false;

            DateTimeOffset? signedInAt = null;
            string value;

            if (items != null && items.TryGetValue(SignedInAtKey, out value))
            {
                signedInAt = SessionLifetime.Parse(value);
            }

            if (!signedInAt.HasValue)
            {
                //  **時刻を持たないチケット**（#568 の前に出したもの）は、チケットを出した時刻から数え、書き込む。
                signedInAt = issuedUtc ?? now;

                if (items != null)
                {
                    items[SignedInAtKey] = SessionLifetime.Format(signedInAt.Value);
                    written = true;
                }
            }

            return limit <= now - signedInAt.Value;
        }
    }
}
