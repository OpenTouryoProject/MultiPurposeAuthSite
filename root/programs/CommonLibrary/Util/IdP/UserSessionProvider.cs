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
//* クラス名        ：UserSessionProvider
//* クラス日本語名  ：サインインしたセッションの記録（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/21  玄人 幸道         新規（#579。サインインしたセッションをサーバの側で記録し、その端末のセッションだけを終えられるようにする）
//*  2026/12/21  玄人 幸道         一覧の画面の読み方・手がかり・1 つを終える・ほかを消す、同時に持てる数の上限を足した（#579 の区切り 2）
//*  2027/01/02  玄人 幸道         セッションの記録の識別子を、暗号論的な乱数の 160 ビット（RandomToken）で作る（#647）
//*  2027/01/02  玄人 幸道         例外を操作ログに書くとき、ToString()（複数行）ではなく Logging.ExceptionSummary（1 行）で書く（操作ログは行を 1 行に保つ。#657）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Log;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Data;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

using Dapper;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// **サインインしたセッションの記録**（#579）。認証のチケットに記録の識別子を持たせ、**記録の無いチケットを断る**。
    /// </summary>
    /// <remarks>
    /// **認証 Cookie は自己完結のチケット**なので、記録が無ければ、サーバの側でセッションを個々に終えられない（OWASP ASVS 5.0.0 7.4.1・7.4.5・7.5.2）。
    ///
    /// | | |
    /// |---|---|
    /// | **いつ作るか** | **サインインしてチケットを作るとき**（<see cref="OnSigningIn"/>）。管理画面の再サインイン（資格情報を確かめない）は、いまの記録を引き継ぐ |
    /// | **どう確かめるか** | **要求のたびに**（<see cref="Validate"/>）。**識別子の無いチケット**（#579 の前に出したもの。人の判断）・**記録の無いチケット**・**利用者か SecurityStamp が記録と合わないチケット**を断る |
    /// | **いつ消すか** | **サインアウトで、その端末の記録だけを消す**（人の判断。#559 までは SecurityStamp を変え、すべての端末のセッションを終えていた）。利用者を消すと、記録も消える（DB は外部キー、mem は <see cref="DeleteByUser"/>） |
    /// | **掃除** | **書き込みのついでに、10 分に 1 回**、サインインから絶対の上限（`AuthCookieAbsoluteExpiresFromHours`）＋ 1 日を過ぎた行を消す |
    ///
    /// **SecurityStamp は値ではなく、その指紋（SHA-256 の Base64url。43 文字）を持つ**（`StampHash`）。
    /// **SecurityStamp が変わった後の記録は、使えないものとして扱う**（すべてのセッションを終える操作・パスワードの変更など。チケットは SecurityStamp の確かめでも断られる）。
    ///
    /// **記録できないとき・読めないときは、通さない**（記録の無いセッションは、終える手段が無い）。
    /// </remarks>
    public static class UserSessionProvider
    {
        #region 定数

        /// <summary>認証のチケット（AuthenticationProperties の Items）に置く、記録の識別子のキー</summary>
        public const string SessionIdKey = ".mpas.session_id";

        /// <summary>
        /// 管理画面の再サインインで、いまの記録を引き継ぐときに、要求の入れ物（HttpContext.Items・OWIN の環境）に置くキー
        /// </summary>
        public const string CarryOverKey = "mpas.session.carry_over_session_id";

        /// <summary>
        /// 要求の確かめで通った記録の識別子を、要求の入れ物に置くキー（サインアウトで、その記録を消すため）
        /// </summary>
        public const string CurrentKey = "mpas.session.current_session_id";

        /// <summary>SecurityStamp のクレームの種類（ASP.NET Identity の既定。両版で同じ）</summary>
        public const string SecurityStampClaimType = "AspNet.Identity.SecurityStamp";

        /// <summary>User-Agent の列の幅</summary>
        public const int MaxLengthOfUserAgent = 256;

        /// <summary>送信元のアドレスの列の幅（IPv6 の文字表記の最大）</summary>
        public const int MaxLengthOfIpAddress = 45;

        /// <summary>最後に使った時刻を書き直す間隔（要求のたびには書かない）</summary>
        private static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(1);

        #endregion

        #region 1 行

        /// <summary>1 行（サインインしたセッション）</summary>
        public class UserSession
        {
            /// <summary>記録の識別子</summary>
            public string Id { get; set; } = "";

            /// <summary>Users.Id</summary>
            public string UserId { get; set; } = "";

            /// <summary>サインインした時の SecurityStamp の指紋</summary>
            public string StampHash { get; set; } = "";

            /// <summary>サインインした時刻（UTC）</summary>
            public DateTime CreatedDate { get; set; }

            /// <summary>最後に使った時刻（UTC。<see cref="TouchInterval"/> ごとに書き直す）</summary>
            public DateTime LastUsedDate { get; set; }

            /// <summary>サインインした時の User-Agent（列の幅で切る）</summary>
            public string UserAgent { get; set; } = "";

            /// <summary>サインインした時の送信元のアドレス</summary>
            public string IpAddress { get; set; } = "";
        }

        /// <summary>mem の入れ物（キーは記録の識別子）</summary>
        private static ConcurrentDictionary<string, UserSession> Sessions = new ConcurrentDictionary<string, UserSession>();

        #endregion

        #region チケットとの結び付け

        /// <summary>
        /// サインインするとき（チケットを作るとき）に、記録を作り、識別子をチケットに書く。
        /// </summary>
        /// <param name="items">チケットのプロパティ（AuthenticationProperties の Items）</param>
        /// <param name="userId">サインインする利用者（Users.Id）</param>
        /// <param name="securityStamp">チケットに入る SecurityStamp</param>
        /// <param name="carriedOver">管理画面の再サインインが引き継ぐ識別子（無ければ null）</param>
        /// <param name="replaced">この要求の確かめで通った記録の識別子（このブラウザが持っていたセッション。無ければ null）</param>
        /// <param name="userAgent">User-Agent</param>
        /// <param name="ipAddress">送信元のアドレス</param>
        /// <remarks>
        /// **識別子がチケットに既にあれば、その記録を使い続ける**（net48 の SecurityStamp の確かめは、同じプロパティでサインインし直す）。
        /// **引き継ぐ識別子・既にある識別子の記録は、同じ利用者のものでなければ使わない**（新しく作る）。
        /// 使い続けるときは、SecurityStamp の指紋を、いまのものに書き直す（2FA の有効化などで変わった後の再サインイン）。
        /// **記録を作れなければ、識別子を書かない**（次の要求の確かめで断られる。記録の無いセッションを通さない）。
        /// **新しく作ったら、このブラウザが持っていた記録（<paramref name="replaced"/>）を消す**（Cookie は上書きされ、もう使われない。
        /// サインアウトせずにサインインし直すと、一覧に使えない記録が残り、同時に持てる数にも数えられていた。別のモデルのレビューで見つかった）。
        /// </remarks>
        public static void OnSigningIn(IDictionary<string, string> items, string userId, string securityStamp,
            string carriedOver, string replaced, string userAgent, string ipAddress)
        {
            if (items == null || string.IsNullOrEmpty(userId))
            {
                return;
            }

            string existing;
            items.TryGetValue(SessionIdKey, out existing);

            foreach (string id in new string[] { carriedOver, existing })
            {
                UserSession kept = string.IsNullOrEmpty(id) ? null : UserSessionProvider.Find(id);

                if (kept != null && kept.UserId == userId)
                {
                    string hash = UserSessionProvider.HashOf(securityStamp);

                    if (kept.StampHash != hash)
                    {
                        UserSessionProvider.UpdateStampHash(id, hash);
                    }

                    items[SessionIdKey] = id;
                    return;
                }
            }

            items.Remove(SessionIdKey);

            try
            {
                DateTime now = DateTime.UtcNow;
                UserSession session = new UserSession()
                {
                    Id = Sts.RandomToken.Create(), // 暗号論的な乱数の 160 ビット（32 文字。列は 38 文字。#647。以前は UUID 1 つ）
                    UserId = userId,
                    StampHash = UserSessionProvider.HashOf(securityStamp),
                    CreatedDate = now,
                    LastUsedDate = now,
                    UserAgent = UserSessionProvider.Cut(userAgent, MaxLengthOfUserAgent),
                    IpAddress = UserSessionProvider.Cut(ipAddress, MaxLengthOfIpAddress)
                };

                UserSessionProvider.Insert(session);
                items[SessionIdKey] = session.Id;
            }
            catch (Exception ex)
            {
                //  **記録できなければ、識別子を書かない**（次の要求で断られる）。理由はログに残す。
                Logging.MyOperationTrace("The sign-in session could not be recorded: " + Logging.ExceptionSummary(ex));
                UserSessionProvider.SweepIfNeeded();
                return;
            }

            //  **このブラウザが持っていた記録を消す**（Cookie は上書きされる。ほかの利用者の記録でも同じ）。
            if (!string.IsNullOrEmpty(replaced) && replaced != carriedOver && replaced != items[SessionIdKey])
            {
                try
                {
                    UserSessionProvider.Delete(replaced);
                }
                catch (Exception ex)
                {
                    //  残っても、Cookie は上書きされるので使われない（掃除で消える）。
                    Logging.MyOperationTrace("The replaced sign-in session could not be deleted: " + ex.GetType().Name);
                }
            }

            UserSessionProvider.EnforceLimit(userId, UserSessionProvider.HashOf(securityStamp), items[SessionIdKey]);

            UserSessionProvider.SweepIfNeeded();
        }

        /// <summary>
        /// 要求のたびに、チケットが記録を持つかを確かめる。
        /// </summary>
        /// <param name="items">チケットのプロパティ</param>
        /// <param name="userId">チケットの利用者（Users.Id）</param>
        /// <param name="securityStamp">チケットの SecurityStamp</param>
        /// <param name="sessionId">通ったときの記録の識別子</param>
        /// <param name="reason">断ったときの理由（ログに出す）</param>
        /// <returns>通すなら true</returns>
        /// <remarks>
        /// **識別子の無いチケット（#579 の前に出したもの）は断る**（人の判断。版を上げると、すべての利用者が一度サインインし直す）。
        /// **読めないときも断る**（記録の無いセッションを通さない）。
        /// 最後に使った時刻は、<see cref="TouchInterval"/> ごとに書き直す（書けなくても通す）。
        /// </remarks>
        public static bool Validate(IDictionary<string, string> items, string userId, string securityStamp,
            out string sessionId, out string reason)
        {
            sessionId = null;
            reason = null;

            string id;
            if (items == null || !items.TryGetValue(SessionIdKey, out id) || string.IsNullOrEmpty(id))
            {
                reason = "the ticket has no session id";
                return false;
            }

            UserSession session;
            try
            {
                session = UserSessionProvider.Find(id);
            }
            catch (Exception ex)
            {
                reason = "the session record could not be read (" + ex.GetType().Name + ")";
                return false;
            }

            if (session == null)
            {
                reason = "the session has been ended";
                return false;
            }

            if (session.UserId != (userId ?? "") || session.StampHash != UserSessionProvider.HashOf(securityStamp))
            {
                reason = "the session does not belong to the ticket";
                return false;
            }

            DateTime now = DateTime.UtcNow;
            if (UserSessionProvider.TouchInterval <= now - session.LastUsedDate)
            {
                try
                {
                    UserSessionProvider.UpdateLastUsed(id, now);
                }
                catch (Exception ex)
                {
                    //  **最後に使った時刻は、一覧に出すためだけ**なので、書けなくても通す。
                    Logging.MyOperationTrace("The last used time of a session could not be updated: " + ex.GetType().Name);
                }
            }

            sessionId = id;
            return true;
        }

        /// <summary>SecurityStamp の指紋（SHA-256 の Base64url）</summary>
        /// <param name="securityStamp">SecurityStamp</param>
        /// <returns>指紋（43 文字）</returns>
        public static string HashOf(string securityStamp)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(securityStamp ?? ""));
                return Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            }
        }

        /// <summary>列の幅で切る</summary>
        /// <param name="value">値</param>
        /// <param name="max">幅</param>
        /// <returns>切った値（null なら空）</returns>
        private static string Cut(string value, int max)
        {
            value = value ?? "";
            return value.Length <= max ? value : value.Substring(0, max);
        }

        #endregion

        #region 読み書き

        /// <summary>1 行を読む</summary>
        /// <param name="id">記録の識別子</param>
        /// <returns>1 行（無ければ null）</returns>
        /// <remarks>**読めないときは例外**（「無い」として返さない。呼び出し元が断る）</remarks>
        public static UserSession Find(string id)
        {
            if (string.IsNullOrEmpty(id) || 38 < id.Length)
            {
                return null;
            }

            if (Config.UserStoreType == EnumUserStoreType.Memory)
            {
                UserSession found;
                return UserSessionProvider.Sessions.TryGetValue(id, out found) ? found : null;
            }

            using (IDbConnection cnn = DataAccess.CreateConnection())
            {
                cnn.Open();
                return cnn.Query<UserSession>(
                    UserSessionProvider.SelectColumns() + " WHERE " + Column("Id") + " = " + Prefix() + "Id",
                    new { Id = id }).FirstOrDefault();
            }
        }

        /// <summary>利用者の記録を読む</summary>
        /// <param name="userId">Users.Id</param>
        /// <returns>記録（新しいものから）</returns>
        public static List<UserSession> GetByUser(string userId)
        {
            if (string.IsNullOrEmpty(userId))
            {
                return new List<UserSession>();
            }

            if (Config.UserStoreType == EnumUserStoreType.Memory)
            {
                return UserSessionProvider.Sessions.Values
                    .Where(x => x.UserId == userId).OrderByDescending(x => x.CreatedDate).ToList();
            }

            using (IDbConnection cnn = DataAccess.CreateConnection())
            {
                cnn.Open();
                return cnn.Query<UserSession>(
                    UserSessionProvider.SelectColumns() + " WHERE " + Column("UserId") + " = " + Prefix() + "UserId",
                    new { UserId = userId }).OrderByDescending(x => x.CreatedDate).ToList();
            }
        }

        /// <summary>利用者の、いまも使えるセッションの記録を読む（一覧の画面）</summary>
        /// <param name="userId">Users.Id</param>
        /// <param name="securityStamp">利用者のいまの SecurityStamp</param>
        /// <returns>記録（最後に使った時刻の新しいものから）</returns>
        /// <remarks>
        /// **いまの SecurityStamp で作ったもので、サインインから絶対の上限（`AuthCookieAbsoluteExpiresFromHours`）を過ぎていないものだけ**を返す
        /// （SecurityStamp が変わった記録は、要求の確かめで断られるので、終わったセッションである）。
        /// </remarks>
        public static List<UserSession> GetAliveByUser(string userId, string securityStamp)
        {
            string hash = UserSessionProvider.HashOf(securityStamp);
            DateTime from = DateTime.UtcNow - Config.AuthCookieAbsoluteExpiresFromHours;

            return UserSessionProvider.GetByUser(userId)
                .Where(x => x.StampHash == hash && from < x.CreatedDate)
                .OrderByDescending(x => x.LastUsedDate).ToList();
        }

        /// <summary>画面に出す、記録の手がかり（記録の識別子そのものは出さない）</summary>
        /// <param name="id">記録の識別子</param>
        /// <returns>手がかり</returns>
        /// <remarks>
        /// **記録の識別子は、チケットに書く値**なので、画面（管理者が見る画面を含む）には出さず、その指紋を出す。
        /// 終える操作は、利用者の記録の中から指紋で引く。
        /// </remarks>
        public static string HandleOf(string id)
        {
            return UserSessionProvider.HashOf("session:" + id);
        }

        /// <summary>利用者のセッションを 1 つ終える（一覧の画面の操作）</summary>
        /// <param name="userId">Users.Id</param>
        /// <param name="handle">記録の手がかり（<see cref="HandleOf"/>）</param>
        /// <returns>終えたなら true（その利用者の記録に無ければ false）</returns>
        /// <remarks>**ほかの利用者の記録は終えない**（手がかりは、その利用者の記録の中だけで引く）。</remarks>
        public static bool EndOfUser(string userId, string handle)
        {
            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(handle))
            {
                return false;
            }

            UserSession found = UserSessionProvider.GetByUser(userId)
                .FirstOrDefault(x => UserSessionProvider.HandleOf(x.Id) == handle);

            if (found == null)
            {
                return false;
            }

            UserSessionProvider.Delete(found.Id);
            return true;
        }

        /// <summary>利用者の、ほかのセッションの記録を消す（「ほかのすべてのセッションを終える」の後始末）</summary>
        /// <param name="userId">Users.Id</param>
        /// <param name="keepId">残す記録の識別子（いまのセッション。無ければすべて消す）</param>
        public static void DeleteOthersOfUser(string userId, string keepId)
        {
            foreach (UserSession s in UserSessionProvider.GetByUser(userId))
            {
                if (s.Id != keepId)
                {
                    UserSessionProvider.Delete(s.Id);
                }
            }
        }

        /// <summary>同時に持てる数（`MaxConcurrentSessionsPerUser`）を超えた分を終える</summary>
        /// <param name="userId">Users.Id</param>
        /// <param name="stampHash">いまの SecurityStamp の指紋</param>
        /// <param name="newId">いま作った記録の識別子（終えない）</param>
        /// <remarks>
        /// **最後に使った時刻が最も古いものから終える**（新しいサインインは断らない。断ると、乗っ取った側が上限まで埋めて、正規の利用者を締め出せる）。
        /// **数えるのは、いまの SecurityStamp の記録だけ**（ほかは、すでに断られる）。
        /// 終えられなくても、サインインは続ける（理由はログに残す）。
        /// </remarks>
        private static void EnforceLimit(string userId, string stampHash, string newId)
        {
            int max = Config.MaxConcurrentSessionsPerUser;

            if (max <= 0)
            {
                return;
            }

            try
            {
                foreach (string id in UserSessionProvider.SessionsToEnd(UserSessionProvider.GetByUser(userId), stampHash, newId, max))
                {
                    UserSessionProvider.Delete(id);
                    Logging.MyOperationTrace(string.Format(
                        "The sign-in session of {0} was ended because the user has more than {1} sessions.", userId, max));
                }
            }
            catch (Exception ex)
            {
                Logging.MyOperationTrace("The number of the sign-in sessions could not be limited: " + Logging.ExceptionSummary(ex));
            }
        }

        /// <summary>
        /// 同時に持てる数を超えたときに、終える記録を選ぶ（#579）。
        /// </summary>
        /// <param name="sessions">その利用者の記録</param>
        /// <param name="stampHash">いまの SecurityStamp の指紋</param>
        /// <param name="newId">いま作った記録の識別子（終えない）</param>
        /// <param name="max">同時に持てる数（0 以下は上限なし）</param>
        /// <returns>終える記録の識別子（最後に使った時刻の古い順）</returns>
        /// <remarks>
        /// **いま作った 1 つを含めて <paramref name="max"/> 個にする。** 数えるのは、いまの SecurityStamp の記録だけ。
        /// **同時のサインインでは、互いを数えずに通り、一時的に上限を超えうる**（上限は、できる限りで守る。`13_CONFIGURATION.md`）。
        /// </remarks>
        public static List<string> SessionsToEnd(IEnumerable<UserSession> sessions, string stampHash, string newId, int max)
        {
            if (max <= 0 || sessions == null)
            {
                return new List<string>();
            }

            List<UserSession> alive = sessions
                .Where(x => x.StampHash == stampHash && x.Id != newId)
                .OrderBy(x => x.LastUsedDate).ToList();

            return alive.Take(Math.Max(0, alive.Count - (max - 1))).Select(x => x.Id).ToList();
        }

        /// <summary>1 行を足す</summary>
        /// <param name="session">1 行</param>
        private static void Insert(UserSession session)
        {
            if (Config.UserStoreType == EnumUserStoreType.Memory)
            {
                UserSessionProvider.Sessions[session.Id] = session;
                return;
            }

            string p = Prefix();
            using (IDbConnection cnn = DataAccess.CreateConnection())
            {
                cnn.Open();
                cnn.Execute(
                    "INSERT INTO " + TableName() + " ("
                    + string.Join(", ", new string[] { "Id", "UserId", "StampHash", "CreatedDate", "LastUsedDate", "UserAgent", "IpAddress" }.Select(x => Column(x)))
                    + ") VALUES (" + p + "Id, " + p + "UserId, " + p + "StampHash, " + p + "CreatedDate, " + p + "LastUsedDate, " + p + "UserAgent, " + p + "IpAddress)",
                    new
                    {
                        session.Id,
                        session.UserId,
                        session.StampHash,
                        session.CreatedDate,
                        session.LastUsedDate,
                        session.UserAgent,
                        session.IpAddress
                    });
            }
        }

        /// <summary>SecurityStamp の指紋を書き直す</summary>
        /// <param name="id">記録の識別子</param>
        /// <param name="stampHash">指紋</param>
        private static void UpdateStampHash(string id, string stampHash)
        {
            if (Config.UserStoreType == EnumUserStoreType.Memory)
            {
                UserSession found;
                if (UserSessionProvider.Sessions.TryGetValue(id, out found))
                {
                    found.StampHash = stampHash;
                }
                return;
            }

            using (IDbConnection cnn = DataAccess.CreateConnection())
            {
                cnn.Open();
                cnn.Execute("UPDATE " + TableName() + " SET " + Column("StampHash") + " = " + Prefix() + "StampHash"
                    + " WHERE " + Column("Id") + " = " + Prefix() + "Id", new { Id = id, StampHash = stampHash });
            }
        }

        /// <summary>最後に使った時刻を書き直す</summary>
        /// <param name="id">記録の識別子</param>
        /// <param name="now">いまの時刻（UTC）</param>
        private static void UpdateLastUsed(string id, DateTime now)
        {
            if (Config.UserStoreType == EnumUserStoreType.Memory)
            {
                UserSession found;
                if (UserSessionProvider.Sessions.TryGetValue(id, out found))
                {
                    found.LastUsedDate = now;
                }
                return;
            }

            using (IDbConnection cnn = DataAccess.CreateConnection())
            {
                cnn.Open();
                cnn.Execute("UPDATE " + TableName() + " SET " + Column("LastUsedDate") + " = " + Prefix() + "LastUsedDate"
                    + " WHERE " + Column("Id") + " = " + Prefix() + "Id", new { Id = id, LastUsedDate = now });
            }
        }

        /// <summary>1 行を消す（そのセッションを終える）</summary>
        /// <param name="id">記録の識別子</param>
        public static void Delete(string id)
        {
            if (string.IsNullOrEmpty(id))
            {
                return;
            }

            if (Config.UserStoreType == EnumUserStoreType.Memory)
            {
                UserSession removed;
                UserSessionProvider.Sessions.TryRemove(id, out removed);
                return;
            }

            using (IDbConnection cnn = DataAccess.CreateConnection())
            {
                cnn.Open();
                cnn.Execute("DELETE FROM " + TableName() + " WHERE " + Column("Id") + " = " + Prefix() + "Id", new { Id = id });
            }
        }

        /// <summary>利用者の記録をすべて消す（mem の利用者の削除。DB は外部キーが消す）</summary>
        /// <param name="userId">Users.Id</param>
        public static void DeleteByUser(string userId)
        {
            if (Config.UserStoreType == EnumUserStoreType.Memory)
            {
                foreach (UserSession s in UserSessionProvider.Sessions.Values.Where(x => x.UserId == userId).ToList())
                {
                    UserSession removed;
                    UserSessionProvider.Sessions.TryRemove(s.Id, out removed);
                }
                return;
            }

            using (IDbConnection cnn = DataAccess.CreateConnection())
            {
                cnn.Open();
                cnn.Execute("DELETE FROM " + TableName() + " WHERE " + Column("UserId") + " = " + Prefix() + "UserId", new { UserId = userId });
            }
        }

        #endregion

        #region 掃除

        /// <summary>前回まとめて消した時刻</summary>
        private static DateTime LastSweep = DateTime.MinValue;

        /// <summary>掃除の間隔を測るための錠</summary>
        private static readonly object SweepLock = new object();

        /// <summary>まとめて消す間隔</summary>
        private static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(10);

        /// <summary>間隔を過ぎていたら、サインインから絶対の上限＋ 1 日を過ぎた行をまとめて消す</summary>
        /// <remarks>**サインアウトを通らずに捨てられたセッション**の行が残るため。**消せなくても、サインインは続ける**</remarks>
        private static void SweepIfNeeded()
        {
            DateTime now = DateTime.UtcNow;

            lock (UserSessionProvider.SweepLock)
            {
                if (now - UserSessionProvider.LastSweep < UserSessionProvider.SweepInterval)
                {
                    return;
                }
                UserSessionProvider.LastSweep = now;
            }

            DateTime limit = now - Config.AuthCookieAbsoluteExpiresFromHours - TimeSpan.FromDays(1);

            try
            {
                if (Config.UserStoreType == EnumUserStoreType.Memory)
                {
                    foreach (UserSession s in UserSessionProvider.Sessions.Values.Where(x => x.CreatedDate <= limit).ToList())
                    {
                        UserSession removed;
                        UserSessionProvider.Sessions.TryRemove(s.Id, out removed);
                    }
                    return;
                }

                using (IDbConnection cnn = DataAccess.CreateConnection())
                {
                    cnn.Open();
                    cnn.Execute("DELETE FROM " + TableName() + " WHERE " + Column("CreatedDate") + " <= " + Prefix() + "Limit", new { Limit = limit });
                }
            }
            catch (Exception ex)
            {
                Logging.MyOperationTrace("The old sign-in sessions could not be swept: " + ex.GetType().Name);
            }
        }

        #endregion

        #region 方言

        /// <summary>読む列（型に写す）</summary>
        /// <returns>SELECT と FROM</returns>
        private static string SelectColumns()
        {
            return "SELECT " + string.Join(", ", new string[] { "Id", "UserId", "StampHash", "CreatedDate", "LastUsedDate", "UserAgent", "IpAddress" }
                .Select(x => Column(x) + " AS " + Alias(x))) + " FROM " + TableName();
        }

        /// <summary>表の名前（方言）</summary>
        /// <returns>表の名前</returns>
        private static string TableName()
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.SqlServer: return "[UserSessions]";
                case EnumUserStoreType.ODPManagedDriver: return "\"UserSessions\"";
                case EnumUserStoreType.PostgreSQL: return "\"usersessions\"";
            }

            return "";
        }

        /// <summary>列の名前（方言）</summary>
        /// <param name="name">列の名前</param>
        /// <returns>列の名前</returns>
        private static string Column(string name)
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.SqlServer: return "[" + name + "]";
                case EnumUserStoreType.ODPManagedDriver: return "\"" + name + "\"";
                case EnumUserStoreType.PostgreSQL: return "\"" + name.ToLowerInvariant() + "\"";
            }

            return "";
        }

        /// <summary>列の別名（型のプロパティの名前。大文字小文字を保つ）</summary>
        /// <param name="name">列の名前</param>
        /// <returns>別名</returns>
        private static string Alias(string name)
        {
            return (Config.UserStoreType == EnumUserStoreType.SqlServer) ? "[" + name + "]" : "\"" + name + "\"";
        }

        /// <summary>パラメタの接頭辞（方言。Oracle だけ `:`）</summary>
        /// <returns>接頭辞</returns>
        private static string Prefix()
        {
            return (Config.UserStoreType == EnumUserStoreType.ODPManagedDriver) ? ":" : "@";
        }

        #endregion
    }
}
