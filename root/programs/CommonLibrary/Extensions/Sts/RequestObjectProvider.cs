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
//* クラス名        ：RequestObjectProvider
//* クラス日本語名  ：登録されたRequestObjectを管理する（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2019/06/20  西野 大介         新規
//*  2026/09/13  玄人 幸道         SQL系: 行なしで500になる不具合と、Result(NULL)のキャストを修正（#207で判明）
//*  2026/09/24  玄人 幸道         有効期限を検証する（期限切れは無いものとして扱う）（#188）
//*  2026/11/03  玄人 幸道         列の幅を超える値は、引かずに「無い」とする（Oracle で 500 になっていた。#331）
//*  2026/12/10  玄人 幸道         預ける口（/par・/ros）の件数の上限を足した（DepositRetryAfterSeconds。#511）
//*  2026/12/10  玄人 幸道         預ける要求 1 件の大きさの上限を足し、Oracle では値を NCLOB として渡すようにした（IsWithinMaxLength・OracleNClob。#513）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;

using System;
using System.Data;
using System.Collections.Generic;
using System.Collections.Concurrent;

using Dapper;
using Oracle.ManagedDataAccess.Client;

namespace MultiPurposeAuthSite.Extensions.Sts
{
    /// <summary>
    /// 登録されたRequestObjectを管理する。
    /// </summary>
    public class RequestObjectProvider
    {
        /// <summary>
        /// RequestObjectBean
        /// （メモリストア用）
        /// </summary>
        private class RequestObjectBean
        {
            /// <summary>Value</summary>
            public string Value = "";
            /// <summary>CreatedDate</summary>
            public DateTime CreatedDate = DateTime.MinValue;
        }

        /// <summary>
        /// RequestObjects
        /// ConcurrentDictionaryは、.NET 4.0の新しいスレッドセーフなHashtable
        /// </summary>
        private static ConcurrentDictionary<string, RequestObjectBean>
            RequestObjects = new ConcurrentDictionary<string, RequestObjectBean>();

        /// <summary>
        /// **これより古い Request Object は、無いものとして扱う**（#188）
        /// </summary>
        /// <remarks>
        /// 預けてから認可要求に使うまでの短い時間だけ有効にする
        /// （Config.RequestObjectExpireTimeSpanFromSeconds。既定 300 秒）。
        /// 以前は CreatedDate を書くだけで読んでおらず、事実上の無期限だった。
        ///
        /// **使い切り（ワンタイム）にはしていない。** 1 回の認可の中で複数回読むため
        /// （同意画面・コード発行・CIBA の開始）、消す場所を決める必要がある（#188 の段階 2 / #229）。
        /// </remarks>
        private static DateTime ExpireLimit
        {
            get { return DateTime.Now - Config.RequestObjectExpireTimeSpanFromSeconds; }
        }

        #region 預け入れの件数の上限（#511）

        /// <summary>上限に当たったときに返す `Retry-After` の上限（秒）</summary>
        public const int DepositRetryAfterMaxSeconds = 60;

        /// <summary>預けた要求（PAR・`/ros`）のキーか</summary>
        /// <param name="urn">キー</param>
        /// <returns>預けた要求のキーなら true</returns>
        /// <remarks>
        /// **預けた要求のキーは GUID（`N` の形。`:` を含まない）**である（`CmnRequestObjectEndpoint`）。
        /// **同じ保管を使うほかの記録（CIBA の使い切りの `jti`。`ciba:` で始まる）は、`:` を含む**ので数えない。
        /// **ほかの記録を足すときも、キーに `:` を含める**（数えないため）。
        /// </remarks>
        public static bool IsDepositKey(string urn)
        {
            return !string.IsNullOrEmpty(urn) && urn.IndexOf(':') < 0;
        }

        /// <summary>上限に当たっているなら、待つ秒数を返す</summary>
        /// <param name="liveDeposits">期限の内の預けた要求の数</param>
        /// <param name="max">上限（0 以下は上限なし）</param>
        /// <param name="expire">預けた要求の期限</param>
        /// <returns>上限に当たっていれば待つ秒数、当たっていなければ null</returns>
        /// <remarks>
        /// **預けた要求は期限で切れ、切れた分だけ空く**ので、期限（既定 300 秒）より長くは待たせない。
        /// **ただし 60 秒を上限にする**（古い行から順に切れるので、たいていはもっと早く空く）。
        /// </remarks>
        public static int? RetryAfterFor(long liveDeposits, int max, TimeSpan expire)
        {
            if (max <= 0 || liveDeposits < max)
            {
                return null;
            }

            int seconds = (int)Math.Ceiling(expire.TotalSeconds);
            return Math.Max(1, Math.Min(RequestObjectProvider.DepositRetryAfterMaxSeconds, seconds));
        }

        /// <summary>預ける口（PAR・`/ros`）で、上限に当たっていれば待つ秒数を返す（#511）</summary>
        /// <returns>上限に当たっていれば待つ秒数（呼ぶ側は `503` ＋ `Retry-After` を返す）、当たっていなければ null</returns>
        /// <remarks>
        /// **認証なしで預けられる口がある**（秘密を持たないクライアントの PAR。#507）ので、
        /// **保管（`mem` ならプロセスのメモリ）を使い切らせないよう、全体の件数に上限を置く**（`Config.RequestObjectMaxCount`）。
        ///
        /// - **全体の件数だけを数える。** クライアントごとの上限は、口ごとのレート制限（`RateLimitPerClientPermits`。#305）に任せる
        ///   （**表にクライアントの列が無い**。預けた要求は期限で切れるので、レート制限があれば生きている件数も抑えられる）
        /// - **CIBA の使い切りの `jti` は数えず、断らない**（`IsDepositKey`。断ると CIBA の要求が通らなくなる）
        /// - **数えてから預けるまでの間は錠を取らない**ので、同時に来た要求の数だけ上限を超えうる（上限は目安である）
        /// - **期限切れの行は数えない**（掃除の前でも）
        /// </remarks>
        public static int? DepositRetryAfterSeconds()
        {
            int max = Config.RequestObjectMaxCount;

            if (max <= 0)
            {
                return null;
            }

            return RequestObjectProvider.RetryAfterFor(
                RequestObjectProvider.CountLiveDeposits(), max, Config.RequestObjectExpireTimeSpanFromSeconds);
        }

        /// <summary>預ける要求 1 件の大きさが、上限の内か（#513）</summary>
        /// <param name="value">保管に入れる値（預ける要求の JSON）</param>
        /// <returns>上限の内なら true</returns>
        /// <remarks>
        /// **上限は `Config.RequestObjectMaxLength`（文字数。0 以下は上限なし）**。**呼ぶ側は、預けずに断る**
        /// （PAR は `413`（本文は `invalid_request`。RFC 9126 §2.3）、`/ros`・外部の `request_uri` は `invalid_request_object`）。
        /// **ストアの方言によらず、同じ要求を同じに扱うため**に、列の幅（Oracle・PostgreSQL は #513 で広げた）ではなく、ここで決める。
        /// </remarks>
        public static bool IsWithinMaxLength(string value)
        {
            int max = Config.RequestObjectMaxLength;
            return max <= 0 || value == null || value.Length <= max;
        }

        /// <summary>期限の内の、預けた要求の数</summary>
        /// <returns>数</returns>
        public static long CountLiveDeposits()
        {
            DateTime limit = RequestObjectProvider.ExpireLimit;

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        switch (Config.UserStoreType)
                        {
                            case EnumUserStoreType.SqlServer:

                                return cnn.ExecuteScalar<long>(
                                    "SELECT COUNT_BIG(*) FROM [RequestObject]" +
                                    " WHERE [CreatedDate] > @Limit AND [Urn] NOT LIKE '%:%'",
                                    new { Limit = limit });

                            case EnumUserStoreType.ODPManagedDriver:

                                return cnn.ExecuteScalar<long>(
                                    "SELECT COUNT(*) FROM \"RequestObject\"" +
                                    " WHERE \"CreatedDate\" > :Limit AND \"Urn\" NOT LIKE '%:%'",
                                    new { Limit = limit });

                            default:

                                return cnn.ExecuteScalar<long>(
                                    "SELECT COUNT(*) FROM \"requestobject\"" +
                                    " WHERE \"createddate\" > @Limit AND \"urn\" NOT LIKE '%:%'",
                                    new { Limit = limit });
                        }
                    }

                default:

                    long count = 0;

                    foreach (KeyValuePair<string, RequestObjectBean> kv in RequestObjectProvider.RequestObjects)
                    {
                        if (RequestObjectProvider.IsDepositKey(kv.Key) && limit < kv.Value.CreatedDate)
                        {
                            count++;
                        }
                    }

                    return count;
            }
        }

        #endregion


        #region 掃除（期限切れの行）

        /// <summary>前回まとめて消した時刻</summary>
        private static DateTime LastSweep = DateTime.MinValue;

        /// <summary>まとめて消す間隔</summary>
        /// <remarks>
        /// **常駐の仕組み（バッチ・タイマ）を増やさず、書き込みのついでに消す**（#188 の案 4）。
        /// 参照時にも期限切れは消えるが、**一度も参照されない行は残る**ため。
        /// 間隔を空けるのは、書き込みのたびに全件を走査しないため。
        /// </remarks>
        private static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(10);

        /// <summary>間隔を過ぎていたら、期限切れの行をまとめて消す</summary>
        private static void SweepIfNeeded()
        {
            DateTime now = DateTime.Now;

            lock (RequestObjectProvider.SweepLock)
            {
                if (now - RequestObjectProvider.LastSweep < RequestObjectProvider.SweepInterval)
                {
                    return;
                }

                RequestObjectProvider.LastSweep = now;
            }

            DateTime limit = RequestObjectProvider.ExpireLimit;

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    foreach (KeyValuePair<string, RequestObjectBean> kv in RequestObjectProvider.RequestObjects)
                    {
                        if (kv.Value.CreatedDate < limit)
                        {
                            RequestObjectProvider.RequestObjects.TryRemove(kv.Key, out RequestObjectBean _);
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
                                    "DELETE FROM [RequestObject] WHERE [CreatedDate] <= @Limit",
                                    new { Limit = limit });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                cnn.Execute(
                                    "DELETE FROM \"RequestObject\" WHERE \"CreatedDate\" <= :Limit",
                                    new { Limit = limit });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                cnn.Execute(
                                    "DELETE FROM \"requestobject\" WHERE \"createddate\" <= @Limit",
                                    new { Limit = limit });

                                break;
                        }
                    }

                    break;
            }
        }

        /// <summary>掃除の間隔を測るための錠</summary>
        private static readonly object SweepLock = new object();

        #endregion

        #region Create

        /// <summary>Create</summary>
        /// <param name="urn">string</param>
        /// <param name="value">string</param>
        public static void Create(string urn, string value)
        {
            // 期限切れの行を、間隔を空けてまとめて消す（#188 の案 4）
            RequestObjectProvider.SweepIfNeeded();

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    RequestObjectProvider.RequestObjects.TryAdd(
                        urn,
                        new RequestObjectBean{
                            Value = value,
                            CreatedDate = DateTime.Now
                        });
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
                                    "INSERT INTO [RequestObject]" +
                                    " ([Urn], [Value], [CreatedDate])" +
                                    " VALUES (@Urn, @Value, @CreatedDate)",
                                    new { Urn = urn, Value = value, CreatedDate = DateTime.Now });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                //  **値は NCLOB として渡す**（#513）。**ODP.NET は、型を指定しない 4000 文字を超える文字列のパラメタを例外で断る**
                                //    （Dapper は型を指定しない。`CmnStore.IsSearchable` の remarks）。
                                cnn.Execute(
                                    "INSERT INTO \"RequestObject\"" +
                                    " (\"Urn\", \"Value\", \"CreatedDate\")" +
                                    " VALUES (:Urn, :Value, :CreatedDate)",
                                    new { Urn = urn, Value = new OracleNClob(value), CreatedDate = DateTime.Now });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                cnn.Execute(
                                    "INSERT INTO \"requestobject\"" +
                                    " (\"urn\", \"value\", \"createddate\")" +
                                    " VALUES (@Urn, @Value, @CreatedDate)",
                                    new { Urn = urn, Value = value, CreatedDate = DateTime.Now });

                                break;
                        }
                    }

                    break;
            }
        }

        #endregion

        #region Oracle の NCLOB のパラメタ

        /// <summary>Oracle に、文字列を NCLOB として渡す Dapper のパラメタ（#513）</summary>
        /// <remarks>
        /// **Dapper は文字列のパラメタの型を指定しない**ので、ODP.NET は 4000 文字を超える値を例外で断る。
        /// **型（`OracleDbType.NClob`）を指定すれば、列（NCLOB）の大きさまで入る。**
        /// </remarks>
        private sealed class OracleNClob : SqlMapper.ICustomQueryParameter
        {
            /// <summary>値</summary>
            private readonly string Value;

            /// <summary>constructor</summary>
            /// <param name="value">値</param>
            public OracleNClob(string value)
            {
                this.Value = value;
            }

            /// <summary>パラメタを足す</summary>
            /// <param name="command">IDbCommand</param>
            /// <param name="name">パラメタの名前</param>
            public void AddParameter(IDbCommand command, string name)
            {
                OracleParameter parameter = new OracleParameter(name, OracleDbType.NClob);
                parameter.Value = (object)this.Value ?? DBNull.Value;
                command.Parameters.Add(parameter);
            }
        }

        #endregion

        #region Get(Reference)

        /// <summary>Get</summary>
        /// <param name="urn">string</param>
        /// <returns>RequestObject</returns>
        public static string Get(string urn)
        {
            string requestObjectValue = "";

            //  **列の幅（38）を超える値は、引くまでもなく「無い」**（#331。Oracle は例外にする）。
            if (!MultiPurposeAuthSite.Data.CmnStore.IsSearchable(urn, 38))
            {
                return requestObjectValue;
            }

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    RequestObjectBean requestObject = null;
                    if (RequestObjectProvider.RequestObjects.TryGetValue(urn, out requestObject)
                        && requestObject.CreatedDate >= RequestObjectProvider.ExpireLimit)
                    {
                        requestObjectValue = requestObject.Value;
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

                                requestObjectValue = cnn.ExecuteScalar<string>(
                                    "SELECT [Value] FROM [RequestObject]"
                                    + " WHERE [Urn] = @Urn AND [CreatedDate] > @Limit",
                                    new { Urn = urn, Limit = RequestObjectProvider.ExpireLimit });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                requestObjectValue = cnn.ExecuteScalar<string>(
                                    "SELECT \"Value\" FROM \"RequestObject\""
                                    + " WHERE \"Urn\" = :Urn AND \"CreatedDate\" > :Limit",
                                    new { Urn = urn, Limit = RequestObjectProvider.ExpireLimit });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                requestObjectValue = cnn.ExecuteScalar<string>(
                                    "SELECT \"value\" FROM \"requestobject\""
                                    + " WHERE \"urn\" = @Urn AND \"createddate\" > @Limit",
                                    new { Urn = urn, Limit = RequestObjectProvider.ExpireLimit });

                                break;
                        }
                    }

                    // **行が無いと ExecuteScalar は null を返す。**
                    //   Memory 分岐は "" を返すので、揃えておく。
                    //   null をそのまま返すと、呼び出し元（CIBA の認可リクエスト）で
                    //   JsonConvert.DeserializeObject(null) となり ArgumentNullException になる。
                    if (requestObjectValue == null)
                    {
                        requestObjectValue = "";
                    }

                    break;
            }

            return requestObjectValue;
        }

        #endregion

        #region Delete

        /// <summary>Delete</summary>
        /// <param name="urn">string</param>
        public static void Delete(string urn)
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:
                    RequestObjectBean requestObject = null;
                    RequestObjectProvider.RequestObjects.TryRemove(urn, out requestObject);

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
                                    "DELETE FROM [RequestObject] WHERE [Urn] = @Urn", new { Urn = urn });

                                break;

                            case EnumUserStoreType.ODPManagedDriver:

                                cnn.Execute(
                                    "DELETE FROM \"RequestObject\" WHERE \"Urn\" = :Urn", new { Urn = urn });

                                break;

                            case EnumUserStoreType.PostgreSQL:

                                cnn.Execute(
                                    "DELETE FROM \"requestobject\" WHERE \"urn\" = @Urn", new { Urn = urn });

                                break;
                        }
                    }

                    break;
            }
        }

        #endregion
    }
}