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
//* クラス名        ：LdapUserDirectory
//* クラス日本語名  ：STS 専用モードの外のストアを、LDAP で引く実装（サンプル）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#641）
//**********************************************************************************

using System;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net;

using MultiPurposeAuthSite.Data;

using Touryo.Infrastructure.Public.Util;

namespace MultiPurposeAuthSite.Samples.LdapUserDirectory
{
    /// <summary>
    /// STS 専用モードの外のストア（`IExternalUserDirectory`。#595）を、LDAP（OpenLDAP の `inetOrgPerson`）で引くサンプル（#641）
    /// </summary>
    /// <remarks>
    /// **使い方**：`dotnet publish` した出力を、サイト（net10.0 版）の bin に写し、設定 `ExternalUserDirectoryType` に
    /// `MultiPurposeAuthSite.Samples.LdapUserDirectory.LdapUserDirectory, MultiPurposeAuthSite.Samples.LdapUserDirectory` を書く（#643）。
    ///
    /// | 設定（appSettings） | 既定 | 中身 |
    /// |---|---|---|
    /// | `LdapUserDirectoryServer` | （必須） | `ホスト[:ポート]` |
    /// | `LdapUserDirectoryUseSsl` | `true` | **LDAPS で繋ぐ**（**false は、閉じた網の中のテストだけ**。パスワードが平文で流れる） |
    /// | `LdapUserDirectoryBindDn`・`LdapUserDirectoryBindPassword` | （必須） | **検索に使う DN**（読むだけの権限にする） |
    /// | `LdapUserDirectorySearchBase` | （必須） | 利用者を探す DN（その下を全部探す） |
    /// | `LdapUserDirectoryObjectClass` | `inetOrgPerson` | 利用者の objectClass |
    /// | `LdapUserDirectoryUserNameAttribute`・`LdapUserDirectoryEmailAttribute` | `uid`・`mail` | 利用者名・メアドの属性 |
    /// | `LdapUserDirectoryEmailConfirmed` | `true` | **メアドを確かめてあるとするか**（ディレクトリが管理するメアドなら true） |
    /// | `LdapUserDirectoryTimeoutSeconds` | `10` | 1 回の要求の上限 |
    ///
    /// - **識別子は `entryUUID`**（OpenLDAP が作る、変わらない値。RFC 4530）。**AD なら `objectGUID`（バイナリ）なので、この実装は合わない**（直して使う）
    /// - **フィルタの値はエスケープする**（`LdapFilter`。RFC 4515 §3）。**DN は組み立てない**（検索で引いた DN で bind する）
    /// - **1 人に決まらなければ、居ないとする**（同じ利用者名・メアドが 2 人以上なら、どちらにもしない）
    /// - **空のパスワードは、bind せずに断る**（空のパスワードの simple bind は、認証なしの bind として通るサーバがある。RFC 4513 §5.1.2）
    /// - **読めない（繋がらない・時間切れ）なら、例外を投げる**（「居ない」として返さない。MPAS は読み取りの失敗を通さない）
    /// - **要求ごとに繋ぎ直す**（接続を共有しないので、スレッドセーフ）
    /// </remarks>
    public sealed class LdapUserDirectory : IExternalUserDirectory
    {
        /// <summary>bind の失敗（invalidCredentials。RFC 4511 §4.1.9）</summary>
        private const int InvalidCredentials = 49;

        /// <inheritdoc/>
        public ExternalUser FindById(string id)
        {
            //  **entryUUID の形（RFC 4122 の文字列）でなければ、引かない**（`sub` などの外から来た値）。
            if (!Guid.TryParseExact(id ?? "", "D", out Guid uuid))
            {
                return null;
            }

            return this.FindOne("entryUUID", uuid.ToString("D"))?.User;
        }

        /// <inheritdoc/>
        public ExternalUser FindByName(string userName)
        {
            return this.FindOne(LdapUserDirectory.Setting("LdapUserDirectoryUserNameAttribute", "uid"), userName)?.User;
        }

        /// <inheritdoc/>
        public ExternalUser FindByEmail(string email)
        {
            return this.FindOne(LdapUserDirectory.Setting("LdapUserDirectoryEmailAttribute", "mail"), email)?.User;
        }

        /// <inheritdoc/>
        public bool CheckPassword(ExternalUser user, string password)
        {
            //  **空のパスワードは、bind しない**（認証なしの bind として通るサーバがある。RFC 4513 §5.1.2）。
            if (user == null || string.IsNullOrEmpty(password))
            {
                return false;
            }

            Found found = (Guid.TryParseExact(user.Id ?? "", "D", out Guid uuid))
                ? this.FindOne("entryUUID", uuid.ToString("D")) : null;

            if (found == null)
            {
                return false;
            }

            using (LdapConnection connection = LdapUserDirectory.Connect())
            {
                try
                {
                    connection.Bind(new NetworkCredential(found.DistinguishedName, password));
                    return true;
                }
                catch (LdapException e) when (e.ErrorCode == LdapUserDirectory.InvalidCredentials)
                {
                    return false;
                }
            }
        }

        #region 部品

        /// <summary>引いた利用者と、その DN</summary>
        private sealed class Found
        {
            /// <summary>利用者</summary>
            public ExternalUser User { get; set; }

            /// <summary>DN（bind に使う）</summary>
            public string DistinguishedName { get; set; }
        }

        /// <summary>属性の値で 1 人を引く</summary>
        /// <param name="attribute">属性</param>
        /// <param name="value">値（外から来た値。エスケープする）</param>
        /// <returns>1 人に決まれば、その利用者。居ない・2 人以上なら null</returns>
        private Found FindOne(string attribute, string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return null;
            }

            string userNameAttribute = LdapUserDirectory.Setting("LdapUserDirectoryUserNameAttribute", "uid");
            string emailAttribute = LdapUserDirectory.Setting("LdapUserDirectoryEmailAttribute", "mail");

            string filter = string.Format(CultureInfo.InvariantCulture, "(&(objectClass={0})({1}={2}))",
                LdapFilter.Escape(LdapUserDirectory.Setting("LdapUserDirectoryObjectClass", "inetOrgPerson")),
                attribute, LdapFilter.Escape(value));

            SearchRequest request = new SearchRequest(
                LdapUserDirectory.Required("LdapUserDirectorySearchBase"), filter, SearchScope.Subtree,
                "entryUUID", userNameAttribute, emailAttribute)
            {
                //  **2 人まで引けば、1 人に決まるかが分かる**
                SizeLimit = 2,
                TimeLimit = LdapUserDirectory.Timeout()
            };

            SearchResponse response;

            using (LdapConnection connection = LdapUserDirectory.Connect())
            {
                connection.Bind(new NetworkCredential(
                    LdapUserDirectory.Required("LdapUserDirectoryBindDn"), LdapUserDirectory.Required("LdapUserDirectoryBindPassword")));

                try
                {
                    response = (SearchResponse)connection.SendRequest(request);
                }
                catch (DirectoryOperationException e) when (e.Response != null && e.Response.ResultCode == ResultCode.SizeLimitExceeded)
                {
                    return null; // 3 人以上（1 人に決まらない）
                }
            }

            if (response.Entries.Count != 1)
            {
                return null;
            }

            SearchResultEntry entry = response.Entries[0];

            return new Found()
            {
                DistinguishedName = entry.DistinguishedName,
                User = new ExternalUser()
                {
                    Id = LdapUserDirectory.First(entry, "entryUUID"),
                    UserName = LdapUserDirectory.First(entry, userNameAttribute),
                    Email = LdapUserDirectory.First(entry, emailAttribute),
                    EmailConfirmed = !string.Equals(
                        LdapUserDirectory.Setting("LdapUserDirectoryEmailConfirmed", "true"), "false", StringComparison.OrdinalIgnoreCase)
                }
            };
        }

        /// <summary>属性の最初の値（文字列）</summary>
        /// <param name="entry">項目</param>
        /// <param name="attribute">属性</param>
        /// <returns>値。無ければ null</returns>
        private static string First(SearchResultEntry entry, string attribute)
        {
            DirectoryAttribute values = entry.Attributes[attribute];

            if (values == null || values.Count == 0)
            {
                return null;
            }

            object[] strings = values.GetValues(typeof(string));

            return (strings.Length == 0) ? null : (string)strings[0];
        }

        /// <summary>LDAP のサーバに繋ぐ（bind はしない）</summary>
        /// <returns>LdapConnection</returns>
        private static LdapConnection Connect()
        {
            LdapConnection connection = new LdapConnection(
                new LdapDirectoryIdentifier(LdapUserDirectory.Required("LdapUserDirectoryServer")))
            {
                AuthType = AuthType.Basic,
                Timeout = LdapUserDirectory.Timeout()
            };

            connection.SessionOptions.ProtocolVersion = 3;
            //  **紹介（referral）は追わない**（設定したサーバの外へ、資格情報を送らない）。
            connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            connection.SessionOptions.SecureSocketLayer = !string.Equals(
                LdapUserDirectory.Setting("LdapUserDirectoryUseSsl", "true"), "false", StringComparison.OrdinalIgnoreCase);

            return connection;
        }

        /// <summary>1 回の要求の上限</summary>
        /// <returns>TimeSpan</returns>
        private static TimeSpan Timeout()
        {
            return TimeSpan.FromSeconds(
                int.TryParse(LdapUserDirectory.Setting("LdapUserDirectoryTimeoutSeconds", "10"), NumberStyles.None, CultureInfo.InvariantCulture, out int seconds)
                && 0 < seconds ? seconds : 10);
        }

        /// <summary>設定（無ければ既定）</summary>
        /// <param name="key">キー</param>
        /// <param name="defaultValue">既定</param>
        /// <returns>値</returns>
        private static string Setting(string key, string defaultValue)
        {
            string value = (GetConfigParameter.GetConfigValue(key) ?? "").Trim();

            return string.IsNullOrEmpty(value) ? defaultValue : value;
        }

        /// <summary>設定（無ければ例外）</summary>
        /// <param name="key">キー</param>
        /// <returns>値</returns>
        private static string Required(string key)
        {
            string value = (GetConfigParameter.GetConfigValue(key) ?? "").Trim();

            if (string.IsNullOrEmpty(value))
            {
                throw new InvalidOperationException("LDAP のサンプルの設定 " + key + " がありません（#641）。");
            }

            return value;
        }

        #endregion
    }
}
