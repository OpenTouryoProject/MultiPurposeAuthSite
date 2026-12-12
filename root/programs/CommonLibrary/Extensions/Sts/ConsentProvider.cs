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
//* クラス名        ：ConsentProvider
//* クラス日本語名  ：同意（consent grant）を記録する。
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/06  玄人 幸道         新規（#272 の段階 2 / D-6）
//*  2026/10/26  玄人 幸道         クライアント単位で同意を消す RevokeByClient を追加（登録の削除で、全利用者の同意を消す。#294）
//*  2026/10/29  玄人 幸道         利用者単位で同意を消す DeleteByUser を追加（mem ストアで利用者の削除後に残っていた。#294）
//*  2026/11/03  玄人 幸道         同意の記録を、読んだ値が変わっていないときだけ書く形にした（同時の 1 件目が主キーの違反で落ち、scope が消え得た。#331）
//*  2026/11/03  玄人 幸道         列の幅を超える値は、引かずに「無い」とする（Oracle で 500 になっていた。#331）
//*  2026/12/11  玄人 幸道         同意の判定と記録を、発行する scope（scopes_supported と登録で絞った後）だけで行う（知らない scope まで記録し、列の幅を超えて 500 になっていた。#524）
//**********************************************************************************

/*
 * 本Providerは、「この利用者が、このクライアントに、どの scope を許したか」を記録する。
 * 本Providerの主キーはUserIDとClientIDで、コレ毎にScopeが許可される。
 * Scopeは許可の度に追加される可能性があるが、削除はされない。
 *
 * 記録するのは同意画面で許可したときだけで、拒否は記録しない（利用者が気を変えられるように）。
 * 許可の度に scope を足し込み、辞書順に並べて持つ（大文字小文字は区別する。RFC 6749 §3.3）。
 *
 * 判定も記録も、発行する scope（Helper.FilterSupportedScopes で、scopes_supported と登録の範囲に絞った後）だけで行う（#524）。
 * 発行しない（知らない）scope は、同意を求める対象でも、記録する対象でもない。
 *
 * 要求の scope が記録の部分集合なら、同意済みとして同意画面を飛ばす。
 * 記録に無い scope が在れば同意画面を出し直し、prompt=none なら consent_required を返す。
 * prompt=consent / select_account なら、記録が在っても同意画面を出す。
 *
 * 取り消し（Revoke）は行ごと消す。呼ぶのは管理画面（利用者が 1 件ずつ取り消す）。
 * クライアントの登録を消すとき（動的登録の DELETE・管理画面の削除）は、RevokeByClient で全利用者の分を消す。
 * 発行済みのトークンは失効しない（そちらは /revoke の役目）。
 * 利用者を消すと、FK（ON DELETE CASCADE）で同意も消える（mem は DeleteByUser が消す）。
 */

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Linq;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Data;

using Dapper;

namespace MultiPurposeAuthSite.Extensions.Sts
{
    /// <summary>
    /// 同意（consent grant）を記録する。
    /// </summary>
    /// <remarks>
    /// **「この利用者が、このクライアントに、どの scope を許したか」を持つ**
    ///
    /// **これが無いと `prompt=none` の判定ができない。**
    /// OIDC Core §3.1.2.1 の `prompt=none` は「UI を出すな。出す必要があるならエラーを返せ」
    /// という意味だが、**「出す必要があるか」は「以前に同意済みか」で決まる。**
    /// **粒度は (利用者, クライアント) で 1 行。** scope は**集合として足し込む**。
    ///
    /// | | |
    /// |---|---|
    /// | 要求 scope が記録の**部分集合** | **同意済み**（同意画面を出さない） |
    /// | 要求 scope に**記録に無いものが在る** | **同意を取り直す**（許可されたら記録に足す） |
    ///
    /// **並びは辞書順に正規化して持つ**（**"openid email" と "email openid" を別物にしない**）。
    /// **`Users.Id` への FK（`ON DELETE CASCADE`）を張ってある**ので、**利用者を消せば同意も消える。**
    /// </remarks>
    public class ConsentProvider
    {
        /// <summary>
        /// ConsentGrant（Memory Provider 用）
        /// キーは MemoryKey(userId, clientId)、値は正規化した scope の文字列。
        /// </summary>
        private static ConcurrentDictionary<string, string> ConsentGrants
            = new ConcurrentDictionary<string, string>();

        /// <summary>Memory Provider のキー</summary>
        /// <param name="userId">UserId</param>
        /// <param name="clientId">ClientID</param>
        /// <returns>キー</returns>
        private static string MemoryKey(string userId, string clientId)
        {
            // **タブで繋ぐ。** guid にも client_id にもタブは入らない。
            return (userId ?? "") + "\t" + (clientId ?? "");
        }

        #region scope の集合

        /// <summary>scope を正規化する（#272 の段階 2）</summary>
        /// <param name="scopes">scope の並び</param>
        /// <returns>空白区切り・重複なし・辞書順</returns>
        /// <remarks>
        /// **並びを意味に含めない**ための正規化である（`NormalizeResponseType` と同じ流儀）。
        /// **`scope` の値は case-sensitive**（RFC 6749 §3.3）なので、**ここでは小文字化しない。**
        /// `response_type` と違い、**以前から小文字化していない**ので、変える理由が無い。
        /// </remarks>
        private static string NormalizeScopes(IEnumerable<string> scopes)
        {
            List<string> normalized = new List<string>();

            if (scopes != null)
            {
                foreach (string scope in scopes)
                {
                    string s = (scope ?? "").Trim();

                    if (!string.IsNullOrEmpty(s) && !normalized.Contains(s))
                    {
                        normalized.Add(s);
                    }
                }
            }

            normalized.Sort(StringComparer.Ordinal);

            return string.Join(" ", normalized);
        }

        /// <summary>記録した scope を分ける</summary>
        /// <param name="scopes">記録（空白区切り）</param>
        /// <returns>scope の一覧</returns>
        private static List<string> SplitScopes(string scopes)
        {
            if (string.IsNullOrEmpty(scopes))
            {
                return new List<string>();
            }

            return scopes.Split(
                new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        }

        /// <summary>発行する scope だけを残す（#524）</summary>
        /// <param name="clientId">ClientID</param>
        /// <param name="scopes">要求された scope</param>
        /// <returns>発行する scope</returns>
        /// <remarks>
        /// **トークンに載せるのと同じ絞り込み**（`Helper.FilterSupportedScopes`。scopes_supported と登録の範囲）。
        /// **以前は要求の scope をそのまま記録していた**ので、知らない scope を並べた要求では、
        /// 記録（`ConsentGrant.Scopes`。3 方言とも 1024 文字）が列の幅を超え、DB のストアで同意したところで 500 になっていた。
        /// **発行する scope だけなら、全部を合わせても列に収まる。**
        /// </remarks>
        private static IEnumerable<string> Issuable(string clientId, IEnumerable<string> scopes)
        {
            return Helper.FilterSupportedScopes(
                (scopes ?? new string[0]).Select(x => (x ?? "").Trim()), clientId);
        }

        #endregion

        #region HasConsent

        /// <summary>同意済みか（#272 の段階 2）</summary>
        /// <param name="userId">UserId</param>
        /// <param name="clientId">ClientID</param>
        /// <param name="requestedScopes">要求された scope</param>
        /// <returns>要求が記録の部分集合なら true</returns>
        /// <remarks>
        /// **要求に、記録に無い scope が 1 つでも在れば false**（同意を取り直す）。
        /// **要求が空なら true**（許すものが無いので、同意を求める意味が無い）。
        /// **比べるのは、発行する scope だけ**（#524）。発行しない（知らない）scope を足しても、同意を取り直さない。
        /// **記録そのものが無ければ、要求が空でも false**（一度も同意していないクライアントには、同意を求める）。
        /// </remarks>
        public static bool HasConsent(string userId, string clientId, IEnumerable<string> requestedScopes)
        {
            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(clientId))
            {
                return false;
            }

            string granted = ConsentProvider.Get(userId, clientId);

            if (granted == null)
            {
                // **記録そのものが無い。**
                return false;
            }

            List<string> grantedScopes = ConsentProvider.SplitScopes(granted);

            foreach (string requested in ConsentProvider.Issuable(clientId, requestedScopes))
            {
                string s = (requested ?? "").Trim();

                if (string.IsNullOrEmpty(s))
                {
                    continue;
                }

                if (!grantedScopes.Contains(s))
                {
                    return false;
                }
            }

            return true;
        }

        #endregion

        #region GrantでScopeを記録

        /// <summary>
        /// 同意を記録する（#272 の段階 2）
        /// 許可した「scope（権限の範囲）の同意履歴」をDBなどに記録・更新するためのメソッド。
        /// </summary>
        /// <param name="userId">UserId</param>
        /// <param name="clientId">ClientID</param>
        /// <param name="scopes">許可された scope</param>
        /// <remarks>
        /// **在れば足し込み、無ければ作る。**
        /// **足し込みにするのは、scope を増やす要求で同意し直したときに、以前の分を失わないため**である。
        /// **記録するのは、発行する scope だけ**（#524）。
        /// **記録する値が空なら書かない**（空の値は Oracle で NULL になり、列の NOT NULL に当たる）。
        /// 書かなければ記録は無いままなので、次も同意を求める（同意を求める側に倒れる）。
        /// </remarks>
        public static void Grant(string userId, string clientId, IEnumerable<string> scopes)
        {
            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(clientId))
            {
                // 記録しない（利用者が居ない経路）
                return;
            }

            //  **読んだ値が変わっていないときだけ書く。負けたら読み直して足し込む**（#331）。
            //    **以前は、同時の 1 件目が主キーの違反で落ち、後の書き込みが前の scope を消し得た。**
            for (int i = 0; i < Data.CmnUserStore.ConcurrencyRetryCount; i++)
            {
                string granted = ConsentProvider.Get(userId, clientId);

                List<string> merged = ConsentProvider.SplitScopes(granted);

                foreach (string scope in ConsentProvider.Issuable(clientId, scopes))
                {
                    string s = (scope ?? "").Trim();

                    if (!string.IsNullOrEmpty(s) && !merged.Contains(s))
                    {
                        merged.Add(s);
                    }
                }

                string value = ConsentProvider.NormalizeScopes(merged);

                //  **変わっていなければ書かない。** 同意画面を通るたびに更新しない。
                //  **空なら書かない**（#524。発行する scope が無い。Oracle では空の値が NULL になる）。
                if (granted == value
                    || string.IsNullOrEmpty(value)
                    || (granted == null && ConsentProvider.TryInsert(userId, clientId, value))
                    || (granted != null && ConsentProvider.TryUpdate(userId, clientId, granted, value)))
                {
                    return;
                }

                System.Threading.Thread.Sleep(Data.CmnUserStore.ConcurrencyRetryDelayMilliseconds());
            }

            //  **書けないまま進むと、同意が記録されない。** 呼ぶ側に知らせる。
            throw new InvalidOperationException("The consent could not be recorded. (conflicts)");
        }

        #endregion

        #region Get (SELECT)

        /// <summary>記録した scope を返す（#272 の段階 2）</summary>
        /// <param name="userId">UserId</param>
        /// <param name="clientId">ClientID</param>
        /// <returns>scope（空白区切り）。記録が無ければ null</returns>
        /// <remarks>**「記録が無い」と「scope が空」を区別する**ので、null で返す。</remarks>
        public static string Get(string userId, string clientId)
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    string value = null;
                    ConsentProvider.ConsentGrants.TryGetValue(
                        ConsentProvider.MemoryKey(userId, clientId), out value);

                    return value;

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        switch (Config.UserStoreType)
                        {
                            case EnumUserStoreType.SqlServer:

                                return cnn.ExecuteScalar<string>(
                                    "SELECT [Scopes] FROM [ConsentGrant]"
                                    + " WHERE [UserId] = @UserId AND [ClientID] = @ClientID",
                                    new { UserId = userId, ClientID = clientId });

                            case EnumUserStoreType.ODPManagedDriver:

                                return cnn.ExecuteScalar<string>(
                                    "SELECT \"Scopes\" FROM \"ConsentGrant\""
                                    + " WHERE \"UserId\" = :UserId AND \"ClientID\" = :ClientID",
                                    new { UserId = userId, ClientID = clientId });

                            case EnumUserStoreType.PostgreSQL:

                                return cnn.ExecuteScalar<string>(
                                    "SELECT \"scopes\" FROM \"consentgrant\""
                                    + " WHERE \"userid\" = @UserId AND \"clientid\" = @ClientID",
                                    new { UserId = userId, ClientID = clientId });
                        }
                    }

                    break;
            }

            return null;
        }

        /// <summary>その利用者の同意を全部返す（#272 の段階 2）</summary>
        /// <param name="userId">UserId</param>
        /// <returns>ClientID と scope の対（1 件も無ければ空）</returns>
        /// <remarks>**管理画面の一覧で使う**（取り消しのため）。</remarks>
        public static List<KeyValuePair<string, string>> GetByUser(string userId)
        {
            List<KeyValuePair<string, string>> all = new List<KeyValuePair<string, string>>();

            if (string.IsNullOrEmpty(userId))
            {
                return all;
            }

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    string prefix = userId + "\t";

                    foreach (KeyValuePair<string, string> kv in ConsentProvider.ConsentGrants)
                    {
                        if (kv.Key.StartsWith(prefix))
                        {
                            all.Add(new KeyValuePair<string, string>(
                                kv.Key.Substring(prefix.Length), kv.Value));
                        }
                    }

                    break;

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        string sql = null;

                        switch (Config.UserStoreType)
                        {
                            case EnumUserStoreType.SqlServer:
                                sql = "SELECT [ClientID], [Scopes] FROM [ConsentGrant]"
                                    + " WHERE [UserId] = @UserId ORDER BY [ClientID]";
                                break;

                            case EnumUserStoreType.ODPManagedDriver:
                                sql = "SELECT \"ClientID\", \"Scopes\" FROM \"ConsentGrant\""
                                    + " WHERE \"UserId\" = :UserId ORDER BY \"ClientID\"";
                                break;

                            case EnumUserStoreType.PostgreSQL:
                                sql = "SELECT \"clientid\", \"scopes\" FROM \"consentgrant\""
                                    + " WHERE \"userid\" = @UserId ORDER BY \"clientid\"";
                                break;
                        }

                        foreach (dynamic row in cnn.Query(sql, new { UserId = userId }))
                        {
                            IDictionary<string, object> r = (IDictionary<string, object>)row;

                            all.Add(new KeyValuePair<string, string>(
                                (string)ConsentProvider.Value(r, "ClientID"),
                                (string)ConsentProvider.Value(r, "Scopes")));
                        }
                    }

                    break;
            }

            return all;
        }

        /// <summary>方言で大文字小文字が違う列名を引く</summary>
        /// <param name="row">1 行</param>
        /// <param name="name">列名</param>
        /// <returns>値</returns>
        /// <remarks>**PostgreSQL は小文字で返る**（引用符なしの識別子が畳まれるため）。</remarks>
        private static object Value(IDictionary<string, object> row, string name)
        {
            if (row.ContainsKey(name))
            {
                return row[name];
            }

            return row.ContainsKey(name.ToLower()) ? row[name.ToLower()] : null;
        }

        #endregion

        #region Revoke (DELETE)

        /// <summary>同意を取り消す（#272 の段階 2）</summary>
        /// <param name="userId">UserId</param>
        /// <param name="clientId">ClientID</param>
        /// <remarks>
        /// **管理画面から呼ぶ。** 取り消した後は、**次の認可で同意画面が出る**
        /// （`prompt=none` なら `consent_required`）。
        ///
        /// **発行済みのトークンは失効しない。** そちらは `/revoke`（RFC 7009）の役目である。
        /// </remarks>
        public static void Revoke(string userId, string clientId)
        {
            //  **列の幅（256）を超える値は、引くまでもなく「無い」**（#331。Oracle は例外にする）。
            if (!MultiPurposeAuthSite.Data.CmnStore.IsSearchable(clientId, 256))
            {
                return;
            }

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    string removed = null;
                    ConsentProvider.ConsentGrants.TryRemove(
                        ConsentProvider.MemoryKey(userId, clientId), out removed);

                    break;

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        switch (Config.UserStoreType)
                        {
                            case EnumUserStoreType.SqlServer:

                                cnn.Execute(
                                    "DELETE FROM [ConsentGrant]"
                                    + " WHERE [UserId] = @UserId AND [ClientID] = @ClientID",
                                    new { UserId = userId, ClientID = clientId });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                cnn.Execute(
                                    "DELETE FROM \"ConsentGrant\""
                                    + " WHERE \"UserId\" = :UserId AND \"ClientID\" = :ClientID",
                                    new { UserId = userId, ClientID = clientId });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                cnn.Execute(
                                    "DELETE FROM \"consentgrant\""
                                    + " WHERE \"userid\" = @UserId AND \"clientid\" = @ClientID",
                                    new { UserId = userId, ClientID = clientId });

                                break;
                        }
                    }

                    break;
            }
        }

        /// <summary>そのクライアントへの同意を、全利用者の分取り消す（#294）</summary>
        /// <param name="clientId">ClientID</param>
        /// <remarks>
        /// **クライアントの登録を消すときに呼ぶ**（動的登録の `DELETE`・管理画面の削除）。
        /// **所有者だけでなく、そのクライアントに同意した全ての利用者の行を消す** —
        /// **払い下げたクライアントへの許可を残さない**（RFC 7592 §2.3）。
        ///
        /// **`ClientID` には外部キーが無い**（構成ファイルのクライアントの同意も記録するため）ので、
        /// **登録の行を消しても、同意は自動では消えない。**
        /// </remarks>
        public static void RevokeByClient(string clientId)
        {
            if (string.IsNullOrEmpty(clientId))
            {
                return;
            }

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    string suffix = "\t" + clientId;

                    foreach (string key in ConsentProvider.ConsentGrants.Keys)
                    {
                        if (key.EndsWith(suffix, StringComparison.Ordinal))
                        {
                            string removed = null;
                            ConsentProvider.ConsentGrants.TryRemove(key, out removed);
                        }
                    }

                    break;

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        switch (Config.UserStoreType)
                        {
                            case EnumUserStoreType.SqlServer:

                                cnn.Execute(
                                    "DELETE FROM [ConsentGrant] WHERE [ClientID] = @ClientID",
                                    new { ClientID = clientId });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                cnn.Execute(
                                    "DELETE FROM \"ConsentGrant\" WHERE \"ClientID\" = :ClientID",
                                    new { ClientID = clientId });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                cnn.Execute(
                                    "DELETE FROM \"consentgrant\" WHERE \"clientid\" = @ClientID",
                                    new { ClientID = clientId });

                                break;
                        }
                    }

                    break;
            }
        }

        /// <summary>その利用者の同意を、全て消す（#294）</summary>
        /// <param name="userId">UserId</param>
        /// <remarks>
        /// **利用者を消すときに呼ぶ**（`CmnUserStore.Delete`）。
        /// **DB では外部キー（`ON DELETE CASCADE`）が消す**ので、**mem だけ**を扱う。
        /// </remarks>
        public static void DeleteByUser(string userId)
        {
            if (string.IsNullOrEmpty(userId)
                || Config.UserStoreType != EnumUserStoreType.Memory)
            {
                return;
            }

            string prefix = userId + "\t";

            foreach (string key in ConsentProvider.ConsentGrants.Keys)
            {
                if (key.StartsWith(prefix, StringComparison.Ordinal))
                {
                    string removed = null;
                    ConsentProvider.ConsentGrants.TryRemove(key, out removed);
                }
            }
        }

        #endregion

        #region Insert / Update

        /// <summary>記録を作る</summary>
        /// <param name="userId">UserId</param>
        /// <param name="clientId">ClientID</param>
        /// <param name="scopes">scope（正規化済み）</param>
        /// <returns>作ったら true（ほかの要求が先に作っていたら false）</returns>
        private static bool TryInsert(string userId, string clientId, string scopes)
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    return ConsentProvider.ConsentGrants.TryAdd(
                        ConsentProvider.MemoryKey(userId, clientId), scopes);

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    try
                    {
                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        DateTime now = DateTime.Now;

                        switch (Config.UserStoreType)
                        {
                            case EnumUserStoreType.SqlServer:

                                cnn.Execute(
                                    "INSERT INTO [ConsentGrant]"
                                    + " ([UserId], [ClientID], [Scopes], [CreatedDate], [UpdatedDate])"
                                    + " VALUES (@UserId, @ClientID, @Scopes, @CreatedDate, @UpdatedDate)",
                                    new
                                    {
                                        UserId = userId, ClientID = clientId, Scopes = scopes,
                                        CreatedDate = now, UpdatedDate = now
                                    });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                cnn.Execute(
                                    "INSERT INTO \"ConsentGrant\""
                                    + " (\"UserId\", \"ClientID\", \"Scopes\", \"CreatedDate\", \"UpdatedDate\")"
                                    + " VALUES (:UserId, :ClientID, :Scopes, :CreatedDate, :UpdatedDate)",
                                    new
                                    {
                                        UserId = userId, ClientID = clientId, Scopes = scopes,
                                        CreatedDate = now, UpdatedDate = now
                                    });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                cnn.Execute(
                                    "INSERT INTO \"consentgrant\""
                                    + " (\"userid\", \"clientid\", \"scopes\", \"createddate\", \"updateddate\")"
                                    + " VALUES (@UserId, @ClientID, @Scopes, @CreatedDate, @UpdatedDate)",
                                    new
                                    {
                                        UserId = userId, ClientID = clientId, Scopes = scopes,
                                        CreatedDate = now, UpdatedDate = now
                                    });

                                break;
                        }
                    }
                    }
                    catch (Exception) when (ConsentProvider.Get(userId, clientId) != null)
                    {
                        //  **ほかの要求が先に作った**（主キーの違反）。
                        return false;
                    }

                    return true;
            }

            return false;
        }

        /// <summary>記録を更新する</summary>
        /// <param name="userId">UserId</param>
        /// <param name="clientId">ClientID</param>
        /// <param name="oldScopes">読んだ scope</param>
        /// <param name="scopes">scope（正規化済み）</param>
        /// <returns>書いたら true（読んだ値が変わっていたら false）</returns>
        private static bool TryUpdate(string userId, string clientId, string oldScopes, string scopes)
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    return ConsentProvider.ConsentGrants.TryUpdate(
                        ConsentProvider.MemoryKey(userId, clientId), scopes, oldScopes);

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        switch (Config.UserStoreType)
                        {
                            case EnumUserStoreType.SqlServer:

                                return 0 < cnn.Execute(
                                    "UPDATE [ConsentGrant] SET [Scopes] = @Scopes, [UpdatedDate] = @UpdatedDate"
                                    + " WHERE [UserId] = @UserId AND [ClientID] = @ClientID AND [Scopes] = @OldScopes",
                                    new
                                    {
                                        UserId = userId, ClientID = clientId,
                                        Scopes = scopes, OldScopes = oldScopes, UpdatedDate = DateTime.Now
                                    });

                            case EnumUserStoreType.ODPManagedDriver:

                                return 0 < cnn.Execute(
                                    "UPDATE \"ConsentGrant\" SET \"Scopes\" = :Scopes, \"UpdatedDate\" = :UpdatedDate"
                                    + " WHERE \"UserId\" = :UserId AND \"ClientID\" = :ClientID AND \"Scopes\" = :OldScopes",
                                    new
                                    {
                                        UserId = userId, ClientID = clientId,
                                        Scopes = scopes, OldScopes = oldScopes, UpdatedDate = DateTime.Now
                                    });

                            case EnumUserStoreType.PostgreSQL:

                                return 0 < cnn.Execute(
                                    "UPDATE \"consentgrant\" SET \"scopes\" = @Scopes, \"updateddate\" = @UpdatedDate"
                                    + " WHERE \"userid\" = @UserId AND \"clientid\" = @ClientID AND \"scopes\" = @OldScopes",
                                    new
                                    {
                                        UserId = userId, ClientID = clientId,
                                        Scopes = scopes, OldScopes = oldScopes, UpdatedDate = DateTime.Now
                                    });

                        }
                    }

                    break;
            }

            return false;
        }

        #endregion
    }
}
