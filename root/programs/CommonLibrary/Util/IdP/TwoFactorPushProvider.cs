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
//* クラス名        ：TwoFactorPushProvider
//* クラス日本語名  ：2FAのプッシュ承認（認証デバイスからの返答）を保持する
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/16  玄人 幸道         新規（#213）
//*  2026/10/31  玄人 幸道         Extensions/Sts から Util/IdP へ移した（配置の見直し。#294）
//*  2026/12/17  玄人 幸道         承認を、利用者ではなくサインインの試み（attempt）に結び付けた（#560）
//*  2026/12/17  玄人 幸道         試みの Cookie の名前に、配備の接頭辞と __Host- を掛ける AttemptCookie を足した（#566）
//**********************************************************************************

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.Sts;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// 2FA のプッシュ承認（認証デバイスからの返答）を保持する。
    ///
    /// **保持はメモリのみ**（#213）。2FA の承認は、ブラウザが `VerifyCode` で待っている
    /// 数分の間だけ必要な一時データなので、CibaProvider のように 4 つのストアへは持たない。
    /// そのため、**複数のサーバで分散する構成では動かない**
    /// （もっとも、2FA のセッション自体がブラウザの Cookie に依存しており、
    /// その構成では別途の手当て（データ保護キーの共有など）が要る）。
    ///
    /// **承認は、利用者ではなく、サインインの試み（attempt）に結び付ける**（OWASP ASVS 5.0.0 6.6.2。#560）。
    /// 以前は利用者の Id で保管していたので、同じ利用者の 2FA の途中にある**どのブラウザでも**、
    /// 承認を受け取ってサインインを終えられた（パスワードを知る者が、正規の利用者と同時に試みると、
    /// 利用者が承認した通知で、先に受け取りに来たほうがサインインした）。
    /// **2FA のコードでは試みを見分けられない**（時刻で決まる形なので、同じ窓の中の 2 つの試みに同じコードが出る）。
    ///
    /// 流れ：
    /// 1. コードを送るとき（SendCode）、`Issue` で試みの値を作り、プッシュの data（`AttemptDataKey`）と、
    ///    待っているブラウザの Cookie（`AttemptCookieName`）の両方に入れる
    /// 2. 認証デバイスは、コードと試みの値を `/2fa_result` へ送り返す（`Approve`）
    /// 3. 待っているブラウザは、Cookie の試みの値と、2FA の途中の利用者の Id の両方が合うときだけ受け取る（`Receive`）
    /// </summary>
    public class TwoFactorPushProvider
    {
        /// <summary>試みの記録</summary>
        private class Attempt
        {
            /// <summary>試みた利用者の ApplicationUser.Id</summary>
            public string UserId;

            /// <summary>試みを作った時刻（UTC）</summary>
            public DateTime IssuedAt;

            /// <summary>承認したコード（まだなら null）</summary>
            public volatile string Code;
        }

        /// <summary>
        /// 試み（試みの値 → 利用者・時刻・承認したコード）
        /// ConcurrentDictionaryは、.NET 4.0の新しいスレッドセーフなHashtable
        /// </summary>
        /// <remarks>
        /// **作るのは、パスワードを通った 2FA の途中の要求（SendCode）だけ**なので、
        /// 件数は 2FA の試みの数で収まる。期限を過ぎたものは、作るたびに掃除する。
        /// </remarks>
        private static ConcurrentDictionary<string, Attempt>
            Attempts = new ConcurrentDictionary<string, Attempt>();

        /// <summary>試みを保持する時間（分）</summary>
        /// <remarks>
        /// ブラウザが待っている間だけ生きていればよい。
        /// 2FA のコード自体の有効期間（既定 3 分）より少し長くしておく。
        /// </remarks>
        public const int ExpireMinutes = 5;

        /// <summary>待っているブラウザに、試みの値を控える Cookie の名前の元（#560）。**書く・読むときは <see cref="AttemptCookie"/> を使う**</summary>
        public const string AttemptCookieName = "mpas_2fa_push_attempt";

        /// <summary>待っているブラウザに、試みの値を控える Cookie の名前（配備の接頭辞と、Secure を強制する配備の `__Host-` を掛けたもの。#566）</summary>
        public static string AttemptCookie
        {
            get
            {
                return Config.PrefixedCookieName(TwoFactorPushProvider.AttemptCookieName);
            }
        }

        /// <summary>プッシュの data で、試みの値を運ぶ項目の名前（#560。認証デバイスが `/2fa_result` へ送り返す）</summary>
        public const string AttemptDataKey = "attempt";

        #region Issue

        /// <summary>試みを作る（コードを送るとき）</summary>
        /// <param name="userId">2FA の途中の利用者の ApplicationUser.Id</param>
        /// <returns>試みの値（推測できない乱数。`RandomToken`）。userId が無ければ null</returns>
        public static string Issue(string userId)
        {
            if (string.IsNullOrEmpty(userId))
            {
                return null;
            }

            TwoFactorPushProvider.Purge();

            string attempt = RandomToken.Create();

            TwoFactorPushProvider.Attempts[attempt] = new Attempt
            {
                UserId = userId,
                IssuedAt = DateTime.UtcNow
            };

            return attempt;
        }

        /// <summary>試みを捨てる（同じブラウザが送り直したとき、前の試み）</summary>
        /// <param name="userId">2FA の途中の利用者の ApplicationUser.Id</param>
        /// <param name="attempt">ブラウザが控えていた前の試みの値（無ければ何もしない）</param>
        /// <remarks>
        /// **送り直すと、ブラウザの Cookie は新しい試みの値になる**ので、前の通知を承認しても、受け取る者が居ない。
        /// 端末には成功と見えて画面が進まないので、**前の試みを捨て、前の通知の承認は断る**（`Approve` が false）。
        /// **ほかの利用者の試みは捨てない。** 同じ利用者のほかのブラウザの試みも、Cookie の値を知らなければ捨てられない
        /// （利用者の Id で一括に捨てると、パスワードを知る者が、正規の利用者の試みを捨てさせられる）。
        /// </remarks>
        public static void Discard(string userId, string attempt)
        {
            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(attempt))
            {
                return;
            }

            Attempt found = null;

            if (TwoFactorPushProvider.Attempts.TryGetValue(attempt, out found) && found.UserId == userId)
            {
                TwoFactorPushProvider.Remove(attempt, found);
            }
        }

        #endregion

        #region Approve

        /// <summary>承認を登録する（認証デバイスから）</summary>
        /// <param name="userId">承認した利用者の ApplicationUser.Id（トークンから引いたもの）</param>
        /// <param name="attempt">プッシュで受け取った試みの値</param>
        /// <param name="code">認証デバイスが返してきた 2FA のコード（検証済み）</param>
        /// <returns>
        /// 登録できたら true。**作っていない試み・ほかの利用者の試み・期限切れは false**
        /// （端末が勝手な試みの値で記録を増やせないようにする）
        /// </returns>
        public static bool Approve(string userId, string attempt, string code)
        {
            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(attempt) || string.IsNullOrEmpty(code))
            {
                return false;
            }

            Attempt found = null;

            if (!TwoFactorPushProvider.Attempts.TryGetValue(attempt, out found)
                || found.UserId != userId
                || TwoFactorPushProvider.IsExpired(found))
            {
                return false;
            }

            found.Code = code;
            return true;
        }

        #endregion

        #region Receive

        /// <summary>承認を取り出す（1 回だけ取り出せる）</summary>
        /// <param name="userId">待っている利用者の ApplicationUser.Id（2FA の途中の Cookie から引いたもの）</param>
        /// <param name="attempt">待っているブラウザが控えた試みの値（Cookie）</param>
        /// <returns>承認済みならコード。無い・まだ・ほかの利用者・期限切れなら null</returns>
        /// <remarks>
        /// **取り出したら消す。** 同じ承認で 2 回サインインできないようにする。
        /// **まだ承認されていない試みは消さない**（待っているブラウザが、続けて問い合わせる）。
        /// </remarks>
        public static string Receive(string userId, string attempt)
        {
            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(attempt))
            {
                return null;
            }

            Attempt found = null;

            if (!TwoFactorPushProvider.Attempts.TryGetValue(attempt, out found)
                || found.UserId != userId)
            {
                // 無い、またはほかの利用者の試み（消さない）
                return null;
            }

            if (TwoFactorPushProvider.IsExpired(found))
            {
                // 期限切れ（捨てる）
                TwoFactorPushProvider.Remove(attempt, found);
                return null;
            }

            string code = found.Code;

            if (string.IsNullOrEmpty(code))
            {
                // まだ承認されていない
                return null;
            }

            //  **消せた 1 つだけが受け取る**（同時に来た問い合わせで、2 回使わせない。#332 と同じ考え方）。
            return TwoFactorPushProvider.Remove(attempt, found) ? code : null;
        }

        #endregion

        #region 補助

        /// <summary>期限を過ぎたか</summary>
        /// <param name="attempt">Attempt</param>
        /// <returns>過ぎていれば true</returns>
        private static bool IsExpired(Attempt attempt)
        {
            return attempt.IssuedAt.AddMinutes(TwoFactorPushProvider.ExpireMinutes) < DateTime.UtcNow;
        }

        /// <summary>その記録のままなら消す</summary>
        /// <param name="key">試みの値</param>
        /// <param name="value">消す記録</param>
        /// <returns>消せたら true</returns>
        private static bool Remove(string key, Attempt value)
        {
            return ((ICollection<KeyValuePair<string, Attempt>>)TwoFactorPushProvider.Attempts)
                .Remove(new KeyValuePair<string, Attempt>(key, value));
        }

        /// <summary>期限を過ぎた試みを消す</summary>
        private static void Purge()
        {
            foreach (KeyValuePair<string, Attempt> pair in TwoFactorPushProvider.Attempts.ToArray())
            {
                if (TwoFactorPushProvider.IsExpired(pair.Value))
                {
                    TwoFactorPushProvider.Remove(pair.Key, pair.Value);
                }
            }
        }

        #endregion
    }
}
