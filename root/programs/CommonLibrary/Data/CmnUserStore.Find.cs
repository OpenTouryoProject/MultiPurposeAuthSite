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
//* クラス名        ：CmnUserStore
//* クラス日本語名  ：CmnUserStore（ライブラリ）の 読み取り
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/30  玄人 幸道         新規（CmnUserStore.cs から partial に分割。#294）
//*  2026/10/30  玄人 幸道         利用者の一覧で、失敗しても 500 にせず、mem でも検索条件と件数を効かせる・ToUpperInvariant に揃える（#294）
//*  2026/10/30  玄人 幸道         net48 の mem で、利用者名を大文字小文字を区別せずに引く（#294）
//*  2026/11/03  玄人 幸道         読み取りの失敗を握らず投げ直す。デッドロックの犠牲なら読み直す（#331）
//*  2026/12/20  玄人 幸道         STS 専用モードのテスト用の利用者を 1 か所で作り、利用者名でも引く（#594）
//*  2026/12/20  玄人 幸道         STS 専用モードでは、外のストア（IExternalUserDirectory）で引いてから影の行を返す（#595）
//*  2027/01/01  玄人 幸道         net48 版も、利用者名で引くときは正規化した列で比べる（3 方言。#645）
//*  2027/01/02  玄人 幸道         STS 専用モードの影の行の SecurityStamp を、暗号論的な乱数の 160 ビット（RandomToken）で作る（#647）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
#if NETFX
using MultiPurposeAuthSite.Entity;
#else
using MultiPurposeAuthSite;
#endif
using MultiPurposeAuthSite.Password;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.Sts;
using MultiPurposeAuthSite.Util.IdP;

using System;
using System.Data;
using System.Linq;
using System.Collections.Generic;

using System.Reflection;

#if NETFX
using System.Web;
#else
using Microsoft.AspNetCore.Http;
using Touryo.Infrastructure.Framework.StdMigration;
#endif

using Dapper;

namespace MultiPurposeAuthSite.Data
{
    /// <summary>CmnUserStore（読み取り）</summary>
    internal partial class CmnUserStore
    {
        #region CRUD(共通)

        #region STS 専用モードの影の行（#595）

        /// <summary>STS 専用モード：外のストアで Id で引き、影の行を返す</summary>
        /// <param name="userId">Id</param>
        /// <returns>ApplicationUser（外のストアに居なければ null）</returns>
        private static ApplicationUser FindShadowById(string userId)
        {
            //  **外から来た値なので、`Users.Id` に入らない値は、外のストアに渡さない**（「居ない」）
            return (string.IsNullOrEmpty(userId) || ExternalUser.MaxLengthOfId < userId.Length) ? null
                : CmnUserStore.Shadow(ExternalUserDirectory.Current.FindById(userId));
        }

        /// <summary>STS 専用モード：外のストアで利用者名で引き、影の行を返す</summary>
        /// <param name="userName">利用者名</param>
        /// <returns>ApplicationUser（外のストアに居なければ null）</returns>
        private static ApplicationUser FindShadowByName(string userName)
        {
            return (string.IsNullOrEmpty(userName) || ExternalUser.MaxLengthOfName < userName.Length) ? null
                : CmnUserStore.Shadow(ExternalUserDirectory.Current.FindByName(userName));
        }

        /// <summary>STS 専用モード：外のストアでメアドで引き、影の行を返す</summary>
        /// <param name="email">メアド</param>
        /// <returns>ApplicationUser（外のストアに居なければ null）</returns>
        internal static ApplicationUser FindShadowByEmail(string email)
        {
            return (string.IsNullOrEmpty(email) || ExternalUser.MaxLengthOfName < email.Length) ? null
                : CmnUserStore.Shadow(ExternalUserDirectory.Current.FindByEmail(email));
        }

        /// <summary>外のストアの利用者の、影の行（MPAS の `Users` の行）を返す</summary>
        /// <param name="external">外のストアの利用者</param>
        /// <returns>ApplicationUser（使えない利用者なら null）</returns>
        /// <remarks>
        /// **STS 専用モードの利用者は、外のストア（LDAP など。`IExternalUserDirectory`）に居る。**
        /// **MPAS の状態**（失敗の数え・ロックアウト・SecurityStamp・2FA・外部ログイン・ロール・クレーム）**は、
        /// 外のストアの識別子を `Id` にした MPAS の行（影の行）と子の表に持つ**（#595）。
        ///
        /// - **行が無ければ、ここで作る**（ジャストインタイムのプロビジョニング）。**パスワードのハッシュは持たない**（外のストアで確かめる）
        /// - **属性（利用者名・メアド・確かめ済み）は、引くたびに外のストアの値で上書きする**（外のストアが正）
        /// - **外のストアに居なくなった利用者は、行が残っても引けない**（サインインできない。残った行を消すのは扱わない）
        /// - **同時に初めて引いた要求が、同じ行を 2 つ作らない**（mem は確かめと足すのを 1 つのロックで、DB は主キーの制約で。負けたら読み直す）
        ///
        /// 以前（#594 まで）は、引くたびに新しい Id の利用者を作り、何も保管しなかったので、
        /// サインインのたびに `sub` が変わり、ロックアウトが効かず、サインアウトでセッションが終わらなかった。
        /// </remarks>
        private static ApplicationUser Shadow(ExternalUser external)
        {
            if (!ExternalUser.IsUsable(external))
            {
                return null;
            }

            //  **作る・写すのが競合で負けたら、読み直す**（3 回まで）
            Exception last = null;

            for (int i = 0; i < 3; i++)
            {
                ApplicationUser user = DataAccess.RetryOnDeadlock(() => CmnUserStore.FindByIdOnce(external.Id));

                if (user == null)
                {
                    user = ApplicationUser.CreateUser(external.UserName, external.Email, external.EmailConfirmed);
                    user.Id = external.Id;
                    //  **SecurityStamp は、行を作るときに決める**（サインアウトで変える。#559）
                    //    **暗号論的な乱数の 160 ビット**（#647。以前は UUID 1 つ。Email・SMS の 2FA のコードの鍵にもなる）
                    user.SecurityStamp = RandomToken.Create();
                    CmnUserStore.CopyAttributes(user, external);

                    bool created;

                    try
                    {
                        created = CmnUserStore.CreateCore(user, ifAbsent: true);
                    }
                    catch (Exception ex) when (Config.UserStoreType != EnumUserStoreType.Memory)
                    {
                        //  **同時に作った要求に、主キーの制約で負けたなら、読み直せば在る**（ログは CreateCore が書いた）。
                        //    **読み直しても無ければ、ほかの原因**（利用者名・メアドの一意の制約、接続の失敗など）なので、最後に投げる例外に残す
                        last = ex;
                        created = false;
                    }

                    if (created)
                    {
                        Logging.MyOperationTrace(string.Format(
                            "{0} was provisioned from the external user directory.", user.Id));
                        return user;
                    }

                    continue;
                }

                if (CmnUserStore.CopyAttributes(user, external))
                {
                    try
                    {
                        CmnUserStore.Update(user);
                    }
                    catch (CmnUserStore.ConcurrencyException)
                    {
                        continue;
                    }
                }

                return user;
            }

            //  **原因を隠さない**（最後の例外を内側に残す。外のストアで利用者名・メアドが変わり、
            //    ほかの影の行と一意の制約で衝突したときも、ここに来る。残った影の行の掃除は扱っていない）
            throw new InvalidOperationException(
                "The shadow user of the external user directory could not be stored: " + external.Id
                + " (the user name or the email may conflict with another shadow user)", last);
        }

        /// <summary>外のストアの属性を、影の行に写す</summary>
        /// <param name="user">影の行</param>
        /// <param name="external">外のストアの利用者</param>
        /// <returns>変わったら true</returns>
        private static bool CopyAttributes(ApplicationUser user, ExternalUser external)
        {
            bool changed = false;

            if (!string.Equals(user.UserName, external.UserName, StringComparison.Ordinal))
            {
                user.UserName = external.UserName;
                changed = true;
            }

            if (!string.Equals(user.Email, external.Email, StringComparison.Ordinal))
            {
                user.Email = external.Email;
                changed = true;
            }

            if (user.EmailConfirmed != external.EmailConfirmed)
            {
                user.EmailConfirmed = external.EmailConfirmed;
                changed = true;
            }

#if NETFX
#else
            //  **net10.0 は、正規化した値の列で引く**（Identity の既定の正規化と同じ形）
            string normalizedUserName = external.UserName.Normalize().ToUpperInvariant();
            string normalizedEmail = external.Email.Normalize().ToUpperInvariant();

            if (!string.Equals(user.NormalizedUserName, normalizedUserName, StringComparison.Ordinal)
                || !string.Equals(user.NormalizedEmail, normalizedEmail, StringComparison.Ordinal))
            {
                user.NormalizedUserName = normalizedUserName;
                user.NormalizedEmail = normalizedEmail;
                changed = true;
            }
#endif

            return changed;
        }

        #endregion

        #region R (Read)

        /// <summary>FindById（**デッドロックの犠牲になったら、読み直す**。#331）</summary>
        /// <remarks>
        /// 本体は `FindByIdOnce`。
        /// **STS 専用モードでは、外のストアで引いてから、影の行を返す**（`FindShadowById`。#595）。
        /// </remarks>
        public static ApplicationUser FindById(string userId)
        {
            if (OnlySts.STSOnly_P)
            {
                return CmnUserStore.FindShadowById(userId);
            }

            return DataAccess.RetryOnDeadlock(() => CmnUserStore.FindByIdOnce(userId));
        }

        /// <summary>ユーザを（Id指定で）検索</summary>
        /// <param name="userId">string</param>
        /// <returns>ApplicationUser</returns>
        private static ApplicationUser FindByIdOnce(string userId)
        {
            // 参照系の機能のため、
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace("★ : " +
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            ApplicationUser user = null;

            try
            {
                // ユーザを（Id指定で）検索

                //  **STS 専用モードでも、ここは MPAS の行（影の行）を引く**（外のストアは `FindShadowById` が引く。#595）。
                // 通常のモードでの実装を行う。
                //  **DB が受け付けない値は、引くまでもなく「無い」**（#331）。
                if (!CmnStore.IsSearchable(userId))
                {
                    return user;
                }

                switch (Config.UserStoreType)
                {
                    case EnumUserStoreType.Memory:

                        user = CmnStore._users.FirstOrDefault(x => x.Id == userId);

                        break;

                    case EnumUserStoreType.SqlServer:
                    case EnumUserStoreType.ODPManagedDriver:
                    case EnumUserStoreType.PostgreSQL: // DMBMS Provider

                        using (IDbConnection cnn = DataAccess.CreateConnection())
                        {
                            cnn.Open();

                            // ユーザの情報の取得
                            IEnumerable<ApplicationUser> users = null;

                            switch (Config.UserStoreType)
                            {
                                case EnumUserStoreType.SqlServer:

                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM [Users] WHERE [Id] = @userId", new { userId = userId });

                                    break;

                                case EnumUserStoreType.ODPManagedDriver:

                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM \"Users\" WHERE \"Id\" = :userId", new { userId = userId });

                                    break;

                                case EnumUserStoreType.PostgreSQL:

                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM \"users\" WHERE \"id\" = @userId", new { userId = userId });

                                    break;
                            }

                            if (users.Count() != 0)
                            {
                                user = users.First();

                                // ユーザの関連情報の取得（ Roles, Logins, Claims, TotpTokens ）
                                CmnStore.SelectChildTablesOfUser(cnn, user);
                            }
                        }

                        break;
                }
            }
            catch (Exception ex)
            {
                //  **読み取りの失敗は「無い」にしない**（#331）。**ログに書いてから投げ直す。**
                Logging.MySQLLogForEx(ex);
                throw;
            }

            return user;
        }

        /// <summary>FindByName（**デッドロックの犠牲になったら、読み直す**。#331）</summary>
        /// <remarks>
        /// 本体は `FindByNameOnce`。
        /// **STS 専用モードでは、外のストアで引いてから、影の行を返す**（`FindShadowByName`。#595）。
        /// </remarks>
        public static ApplicationUser FindByName(string userName)
        {
            if (OnlySts.STSOnly_P)
            {
                return CmnUserStore.FindShadowByName(userName);
            }

            return DataAccess.RetryOnDeadlock(() => CmnUserStore.FindByNameOnce(userName));
        }

        /// <summary>ユーザを（ユーザ名指定で）検索</summary>
        /// <param name="userName">string</param>
        /// <returns>ApplicationUser</returns>
        private static ApplicationUser FindByNameOnce(string userName)
        {
            // 参照系の機能のため、
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace("★ : " +
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            ApplicationUser user = null;
            IEnumerable<ApplicationUser> users = null;

            try
            {
                // ユーザを（ユーザ名指定で）検索

                //  **STS 専用モードでも、ここは MPAS の行（影の行）を引く**（外のストアは `FindShadowByName` が引く。#595）。
                // 通常のモードでの実装を行う。
                //  **DB が受け付けない値は、引くまでもなく「無い」**（#331）。
                if (!CmnStore.IsSearchable(userName))
                {
                    return user;
                }

                switch (Config.UserStoreType)
                {
                    case EnumUserStoreType.Memory:

#if NETFX
                        //  **大文字小文字を区別しない**（#294。SQL Server の既定の照合順序に揃える。
                        //    以前は区別していて、大文字小文字だけが違う利用者を作れた）。
                        user = CmnStore._users.FirstOrDefault(
                            x => string.Equals(x.UserName, userName, StringComparison.OrdinalIgnoreCase));
#else
                        user = CmnStore._users.FirstOrDefault(x => x.NormalizedUserName == userName.ToUpperInvariant());
#endif

                        break;

                    case EnumUserStoreType.SqlServer:
                    case EnumUserStoreType.ODPManagedDriver:
                    case EnumUserStoreType.PostgreSQL: // DMBMS Provider

                        using (IDbConnection cnn = DataAccess.CreateConnection())
                        {
                            cnn.Open();

                            // ユーザの情報の取得
                            switch (Config.UserStoreType)
                            {
                                case EnumUserStoreType.SqlServer:
#if NETFX
                                    //  **net48 版も、正規化した列で比べる**（#645。net10.0 版と同じ。以前は元の列とそのままの値で比べ、
                                    //    Oracle・PostgreSQL では大文字小文字を区別した。SQL Server は既定の照合順序に任せていた）
                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM [Users] WHERE [NormalizedUserName] = @userName", new { userName = ApplicationUser.NormalizeKey(userName) });
#else
                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM [Users] WHERE [NormalizedUserName] = @userName", new { userName = userName.ToUpperInvariant() });
#endif
                                    break;

                                case EnumUserStoreType.ODPManagedDriver:
#if NETFX
                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM \"Users\" WHERE \"NormalizedUserName\" = :userName", new { userName = ApplicationUser.NormalizeKey(userName) });
#else
                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM \"Users\" WHERE \"NormalizedUserName\" = :userName", new { userName = userName.ToUpperInvariant() });
#endif
                                    break;

                                case EnumUserStoreType.PostgreSQL:
#if NETFX
                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM \"users\" WHERE \"normalizedusername\" = @userName", new { userName = ApplicationUser.NormalizeKey(userName) });
#else
                                    users = cnn.Query<ApplicationUser>(
                                        "SELECT * FROM \"users\" WHERE \"normalizedusername\" = @userName", new { userName = userName.ToUpperInvariant() });
#endif
                                    break;
                            }

                            if (users.Count() != 0)
                            {
                                user = users.First();

                                // ユーザの関連情報の取得（ Roles, Logins, Claims, TotpTokens ）
                                CmnStore.SelectChildTablesOfUser(cnn, user);
                            }
                        }

                        break;
                }
            }
            catch (Exception ex)
            {
                //  **読み取りの失敗は「無い」にしない**（#331）。**ログに書いてから投げ直す。**
                Logging.MySQLLogForEx(ex);
                throw;
            }

            return user;
        }

        /// <summary>Users（**デッドロックの犠牲になったら、読み直す**。#331）</summary>
        /// <remarks>本体は `UsersOnce`。</remarks>
        public static IQueryable<ApplicationUser> Users
        {
            get
            {
                return DataAccess.RetryOnDeadlock(() => CmnUserStore.UsersOnce);
            }
        }

        /// <summary>ユーザ一覧を返す。</summary>
        /// <remarks>
        /// ★ マルチテナント化対応を施した
        /// （場合によってはページングも必要になる）
        /// </remarks>
        private static IQueryable<ApplicationUser> UsersOnce
        {
            get
            {
                // 管理系の機能のため、
                OnlySts.STSOnly_M();

                // Debug
                Logging.MyDebugSQLTrace("★ : " +
                    MethodBase.GetCurrentMethod().DeclaringType.FullName +
                    "." + MethodBase.GetCurrentMethod().Name +
                    Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

                IEnumerable<ApplicationUser> users = null;

                // ASP.NET Identity上に検索条件を渡すI/Fが無いので已む無くSession。
                string searchConditionOfUsers = "";
#if NETFX
                searchConditionOfUsers = (string)HttpContext.Current.Session["SearchConditionOfUsers"];
                HttpContext.Current.Session["SearchConditionOfUsers"] = ""; // クリアしないと・・・
#else
                searchConditionOfUsers = (string)MyHttpContext.Current.Session.GetString("SearchConditionOfUsers");
                MyHttpContext.Current.Session.SetString("SearchConditionOfUsers", ""); // クリアしないと・・・
#endif

                // 検索条件で検索されたユーザ一覧を返す。
                try
                {
                    switch (Config.UserStoreType)
                    {
                        case EnumUserStoreType.Memory:

                            //  **検索条件と件数を、DB と同じく効かせる**（#294。以前は全件を返していた）。
                            //    `Like` と同じく部分一致。**大文字小文字は区別しない**（SQL Server の既定の照合順序に揃える）。
                            users = CmnStore._users
                                .Where(x => string.IsNullOrEmpty(searchConditionOfUsers)
                                    || (x.UserName ?? "").IndexOf(searchConditionOfUsers, StringComparison.OrdinalIgnoreCase) >= 0)
                                .Take(Config.UserListCount)
                                .ToList();

                            break;

                        case EnumUserStoreType.SqlServer:
                        case EnumUserStoreType.ODPManagedDriver:
                        case EnumUserStoreType.PostgreSQL: // DMBMS Provider

                            string sql = "";
                            using (IDbConnection cnn = DataAccess.CreateConnection())
                            {
                                switch (Config.UserStoreType)
                                {
                                    case EnumUserStoreType.SqlServer:

                                        sql = "SELECT TOP {0} * FROM [Users] ";

                                        // Like
                                        if (!string.IsNullOrEmpty(searchConditionOfUsers))
                                        {
                                            if (sql.IndexOf(" WHERE ") == -1)
                                                sql += " WHERE";
                                            else
                                                sql += " AND";

                                            sql += " [UserName] Like CONCAT('%', @searchConditionOfUsers, '%')";
                                        }

                                        // TOP（`UserListCount` は int なので、空の場合は無い）
                                        sql = string.Format(sql, Config.UserListCount);

                                        break;

                                    case EnumUserStoreType.ODPManagedDriver:

                                        sql = "SELECT * FROM \"Users\" WHERE ROWNUM <= {0}";

                                        // Like
                                        if (!string.IsNullOrEmpty(searchConditionOfUsers))
                                            sql += " AND \"UserName\" Like '%' || :searchConditionOfUsers || '%'";

                                        // TOP（`UserListCount` は int なので、空の場合は無い）
                                        sql = string.Format(sql, Config.UserListCount);

                                        break;

                                    case EnumUserStoreType.PostgreSQL:

                                        sql = "SELECT * FROM \"users\"";

                                        // Like
                                        if (!string.IsNullOrEmpty(searchConditionOfUsers))
                                        {
                                            if (sql.IndexOf(" WHERE ") == -1)
                                                sql += " WHERE";
                                            else
                                                sql += " AND";

                                            sql += " \"username\" Like CONCAT('%', @searchConditionOfUsers, '%')";
                                        }

                                        // TOP
                                        sql += " LIMIT {0}";
                                        sql = string.Format(sql, Config.UserListCount);

                                        break;
                                }

                                cnn.Open();
                                users = cnn.Query<ApplicationUser>(sql, new
                                {
                                    searchConditionOfUsers = searchConditionOfUsers
                                });
                            }

                            break;
                    }
                }
                catch (Exception ex)
                {
                    //  **読み取りの失敗は「無い」にしない**（#331）。**ログに書いてから投げ直す。**
                    Logging.MySQLLogForEx(ex);
                    throw;
                }

                // IQueryableとして戻す。
                return users.AsQueryable();
            }
        }

        #endregion

        #endregion
    }
}