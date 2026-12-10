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
//* クラス名        ：CustomizedConfirmationProvider
//* クラス日本語名  ：CustomizedConfirmationProvider（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/06/07  西野 大介         新規
//*  2026/10/30  玄人 幸道         利用者の削除で、確認待ちを消す DeleteCustomizedConfirmationData を追加（mem。#294）
//*  2026/12/10  玄人 幸道         Oracle では、確認待ちの中身を NCLOB として渡すようにした（列を NCLOB に広げた。#514）
//**********************************************************************************

using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Co;

using System;
using System.Data;
using System.Collections.Generic;
using System.Collections.Concurrent;

using Dapper;
using Newtonsoft.Json;

using Touryo.Infrastructure.Framework.Authentication;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>CustomizedConfirmationData</summary>
    public class CustomizedConfirmationJson
    {
        [JsonProperty(PropertyName = OAuth2AndOIDCConst.code)]
        public string Code { get; set; }

        [JsonProperty(PropertyName = OAuth2AndOIDCConst.Scope_Email)]
        public string Email { get; set; }
    }

    /// <summary>CustomizedConfirmationRet</summary>
    public class CustomizedConfirmationRet
    {
        public string Value { get; set; }
        public DateTime CreatedDate { get; set; }
    }

    /// <summary>CustomizedConfirmationProvider</summary>
    public class CustomizedConfirmationProvider
    {
        /// <summary>シングルトン</summary>
        private static CustomizedConfirmationProvider _CustomizedConfirmationProvider = new CustomizedConfirmationProvider();

        /// <summary>
        /// CustomizedConfirmationData
        /// ConcurrentDictionaryは、.NET 4.0の新しいスレッドセーフなHashtable
        /// </summary>
        private static ConcurrentDictionary<string, string> CustomizedConfirmationData = new ConcurrentDictionary<string, string>();

        /// <summary>GetInstance</summary>
        /// <returns>CustomizedConfirmationProvider</returns>
        public static CustomizedConfirmationProvider GetInstance()
        {
            return CustomizedConfirmationProvider._CustomizedConfirmationProvider;
        }

        #region Create

        /// <summary>CreateCustomizedConfirmationData</summary>
        /// <param name="userID">string</param>
        /// <param name="CustomizedConfirmationJson">customizedConfirmationJson</param>
        public void CreateCustomizedConfirmationData(string userID, CustomizedConfirmationJson customizedConfirmationJson)
        {
            string json = JsonConvert.SerializeObject(customizedConfirmationJson);

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    // Memoryでは、有効期限のチェックはしない。
                    string temp = "";
                    CustomizedConfirmationProvider.CustomizedConfirmationData.TryRemove(userID, out temp);
                    CustomizedConfirmationProvider.CustomizedConfirmationData.TryAdd(userID, json);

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

                                cnn.Execute("DELETE FROM [CustomizedConfirmation] WHERE [UserId] = @UserId", new { UserId = userID });
                                cnn.Execute(
                                    "INSERT INTO [CustomizedConfirmation] ([UserId], [Value], [CreatedDate]) VALUES (@UserId, @Value, @CreatedDate)",
                                    new { UserId = userID, Value = json, CreatedDate = DateTime.Now });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                cnn.Execute("DELETE FROM \"CustomizedConfirmation\" WHERE \"UserId\" = :UserId", new { UserId = userID });
                                cnn.Execute(
                                    "INSERT INTO \"CustomizedConfirmation\" (\"UserId\", \"Value\", \"CreatedDate\") VALUES (:UserId, :Value, :CreatedDate)",
                                    //  **値は NCLOB として渡す**（#514。画面で入れた新しいメアドが入り、長さの上限が無い）。
                                    new { UserId = userID, Value = new OracleNClob(json), CreatedDate = DateTime.Now });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                cnn.Execute("DELETE FROM \"customizedconfirmation\" WHERE \"userid\" = @UserId", new { UserId = userID });
                                cnn.Execute(
                                    "INSERT INTO \"customizedconfirmation\" (\"userid\", \"value\", \"createddate\") VALUES (@UserId, @Value, @CreatedDate)",
                                    new { UserId = userID, Value = json, CreatedDate = DateTime.Now });

                                break;
                        }
                    }

                    break;
            }
        }

        #endregion

        #region Delete

        /// <summary>DeleteCustomizedConfirmationData</summary>
        /// <param name="userID">string</param>
        /// <remarks>
        /// **利用者を消すときに呼ぶ**（`CmnUserStore.Delete`。#294）。
        /// **確認待ちは新しいメアドを持つ**が、**外部キーが無い**ので、利用者を消しても残っていた。
        /// **DB では `CmnUserStore.Delete` が同じトランザクションで消す**ので、**mem だけ**を扱う。
        /// </remarks>
        public void DeleteCustomizedConfirmationData(string userID)
        {
            if (string.IsNullOrEmpty(userID)
                || Config.UserStoreType != EnumUserStoreType.Memory)
            {
                return;
            }

            string temp = "";
            CustomizedConfirmationProvider.CustomizedConfirmationData.TryRemove(userID, out temp);
        }

        #endregion

        #region Get(Reference)

        /// <summary>CheckCustomizedConfirmationData</summary>
        /// <param name="userID">string</param>
        /// <param name="code">string</param>
        /// <param name="isExpired">string</param>
        public string CheckCustomizedConfirmationData(string userID, string code, out bool isExpired)
        {
            isExpired = false;
            CustomizedConfirmationJson customizedConfirmationJson = null;

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    string temp = "";
                    CustomizedConfirmationProvider.CustomizedConfirmationData.TryRemove(userID, out temp);
                    if (string.IsNullOrEmpty(temp))
                    {
                        return "";
                    }

                    // Memoryでは、有効期限のチェックはしない。
                    customizedConfirmationJson = (CustomizedConfirmationJson)JsonConvert.DeserializeObject<CustomizedConfirmationJson>(temp);
                    if (code == customizedConfirmationJson.Code)
                    {
                        return customizedConfirmationJson.Email;
                    }
                    else
                    {
                        return "";
                    }
                    //break;

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    CustomizedConfirmationRet customizedConfirmationRet = null;
                    IEnumerable<CustomizedConfirmationRet> customizedConfirmationRets = null;

                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        switch (Config.UserStoreType)
                        {
                            case EnumUserStoreType.SqlServer:

                                customizedConfirmationRets = cnn.Query<CustomizedConfirmationRet>(
                                    "SELECT [Value], [CreatedDate] FROM [CustomizedConfirmation] WHERE [UserId] = @UserId", new { UserId = userID });
                                cnn.Execute("DELETE FROM [CustomizedConfirmation] WHERE [UserId] = @UserId", new { UserId = userID });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                customizedConfirmationRets = cnn.Query<CustomizedConfirmationRet>(
                                    "SELECT \"Value\", \"CreatedDate\" FROM \"CustomizedConfirmation\" WHERE \"UserId\" = :UserId", new { UserId = userID });
                                cnn.Execute("DELETE FROM \"CustomizedConfirmation\" WHERE \"UserId\" = :UserId", new { UserId = userID });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                customizedConfirmationRets = cnn.Query<CustomizedConfirmationRet>(
                                   "SELECT \"value\", \"createddate\" FROM \"customizedconfirmation\" WHERE \"userid\" = @UserId", new { UserId = userID });
                                cnn.Execute("DELETE FROM \"customizedconfirmation\" WHERE \"userid\" = @UserId", new { UserId = userID });

                                break;
                        }
                    }

                    // 件数チェック
                    if (customizedConfirmationRets.AsList().Count == 0)
                    {
                        return "";
                    }

                    // 有効期限のチェック
                    customizedConfirmationRet = customizedConfirmationRets.AsList()[0];
                    if (DateTime.Now <= customizedConfirmationRet.CreatedDate.Add(Config.EmailConfirmationTokenLifespanFromHours))
                    {
                        customizedConfirmationJson = (CustomizedConfirmationJson)JsonConvert.DeserializeObject<CustomizedConfirmationJson>(customizedConfirmationRet.Value);
                        if (code == customizedConfirmationJson.Code)
                        {
                            return customizedConfirmationJson.Email;
                        }
                        else
                        {
                            return "";
                        }
                    }
                    else
                    {
                        isExpired = true;
                        return "";
                    }

                    //break;
            }

            return "";
        }

        #endregion
    }
}