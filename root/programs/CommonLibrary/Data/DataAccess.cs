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
//* クラス名        ：DataAccess
//* クラス日本語名  ：DataAccess（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/04/24  西野 大介         新規
//*  2026/11/03  玄人 幸道         デッドロックの犠牲になった読み取りを読み直す（#331）
//*  2026/11/04  玄人 幸道         やり直しても結果が変わらない書き込みも、デッドロックの犠牲になったらやり直す（#332）
//*  2026/12/10  玄人 幸道         OracleNClob を足した（Oracle に、4000 文字を超える文字列を NCLOB として渡す。#513 の RequestObjectProvider から移した。#514）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;

using System;
using System.Data;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Oracle.ManagedDataAccess.Client;

#if NETCORE
using Npgsql;
using Microsoft.Data.SqlClient;
#else
using System.Data.SqlClient;
#endif


using Dapper;
using StackExchange.Profiling.Data;

using Touryo.Infrastructure.Public.Util;

namespace MultiPurposeAuthSite.Data
{
    /// <summary>DataAccessクラス</summary>
    public class DataAccess
    {
        #region DB接続

        /// <summary>Connectionオブジェクト生成メソッド</summary>
        /// <returns>IDbConnection</returns>
        public static IDbConnection CreateConnection()
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.SqlServer:
                    //return new SqlConnection(GetConfigParameter.GetConnectionString("ConnectionString_SQL"));
                    return new ProfiledDbConnection(
                        new SqlConnection(GetConfigParameter.GetConnectionString("ConnectionString_SQL")),
                        new TraceDbProfiler());

                case EnumUserStoreType.ODPManagedDriver:
                    //return new OracleConnection(GetConfigParameter.GetConnectionString("ConnectionString_ODP"));
                    return new ProfiledDbConnection(
                        new OracleConnection(GetConfigParameter.GetConnectionString("ConnectionString_ODP")),
                        new TraceDbProfiler());

#if NETCORE
                case EnumUserStoreType.PostgreSQL:
                    //return new NpgsqlConnection(GetConfigParameter.GetConnectionString("ConnectionString_NPS"));
                    return new ProfiledDbConnection(
                        new NpgsqlConnection(GetConfigParameter.GetConnectionString("ConnectionString_NPS")),
                        new TraceDbProfiler());
#endif

                default:
                    return null;
            }
        }

#endregion

        #region 読み取りのやり直し

        /// <summary>読み取りを試す回数（#331）</summary>
        private const int ReadAttempts = 3;

        /// <summary>読み取りを、デッドロックの犠牲になったら読み直す（#331）</summary>
        /// <typeparam name="T">読んだ値の型</typeparam>
        /// <param name="read">読み取り（**状態を変えないこと**）</param>
        /// <returns>読んだ値</returns>
        /// <remarks>
        /// **SQL Server は、読み取りもデッドロックの犠牲に選ぶ**（エラー 1205）。
        /// 以前は読み取りの失敗を握っていたので、**「居ない」「ロールが無い」として返っていた。**
        /// 握らなくしたので、**読み直さないと 500 になる。**
        /// Oracle・PostgreSQL の読み取りは、行のロックを取らないので当たらない。
        /// </remarks>
        public static T RetryOnDeadlock<T>(Func<T> read)
        {
            return DataAccess.Retry(read, DataAccess.ReadAttempts);
        }

        /// <summary>書き込みを試す回数（#332）</summary>
        /// <remarks>**同じ行を同時に書く要求が多い**（同じ値を同時に引き換える）ので、読み取りより多くやり直す。</remarks>
        private const int WriteAttempts = 10;

        /// <summary>書き込みを、デッドロックの犠牲になったらやり直す（#332）</summary>
        /// <typeparam name="T">結果の型（行数など）</typeparam>
        /// <param name="write">書き込み（**やり直しても結果が変わらないこと**）</param>
        /// <returns>結果</returns>
        /// <remarks>
        /// **条件付きの更新・削除に限る**（使用済みにする、引き換えた行を消す）。
        /// **先に済んだ側がいれば、やり直しは 0 行になる**ので、二重には書かない。
        /// **SQL Server は、同じ行の更新・削除が重なると、片方をデッドロックの犠牲にする**（エラー 1205。
        /// 同じリフレッシュトークンを同時に使うと 500 になっていた）。
        /// </remarks>
        public static T RetryWriteOnDeadlock<T>(Func<T> write)
        {
            return DataAccess.Retry(write, DataAccess.WriteAttempts);
        }

        /// <summary>デッドロックの犠牲になったら、やり直す</summary>
        /// <typeparam name="T">結果の型</typeparam>
        /// <param name="operation">操作</param>
        /// <param name="attempts">試す回数</param>
        /// <returns>結果</returns>
        private static T Retry<T>(Func<T> operation, int attempts)
        {
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    return operation();
                }
                catch (Exception ex) when (attempt < attempts && DataAccess.IsDeadlockVictim(ex))
                {
                    //  **記録は呼ぶ側で済んでいる。** 少し待ってやり直す。
                    Thread.Sleep(10 * attempt);
                }
            }
        }

        /// <summary>デッドロックの犠牲か（SQL Server のエラー 1205）</summary>
        /// <param name="ex">例外</param>
        /// <returns>犠牲なら true</returns>
        private static bool IsDeadlockVictim(Exception ex)
        {
            SqlException sql = ex as SqlException;
            return sql != null && sql.Number == 1205;
        }

        #endregion

        #region 初期化

        /// <summary>DBMSの初期化確認メソッド</summary>
        /// <returns>bool</returns>
        public static Task<bool> IsDBMSInitialized()
        {
            // テスト時の機能のため、
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace("★ : " +
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            try
            {
                using (IDbConnection cnn = DataAccess.CreateConnection())
                {
                    cnn.Open();
                    int count = 0;

                    // [Roles] が [Users] に先立って登録されるので。
                    switch (Config.UserStoreType)
                    {
                        case EnumUserStoreType.SqlServer:

                            count = cnn.ExecuteScalar<int>("SELECT COUNT(*) FROM [Roles]");

                            break;

                        case EnumUserStoreType.ODPManagedDriver:

                            count = cnn.ExecuteScalar<int>("SELECT COUNT(*) FROM \"Roles\"");

                            break;

                        case EnumUserStoreType.PostgreSQL:

                            count = cnn.ExecuteScalar<int>("SELECT COUNT(*) FROM \"roles\"");

                            break;
                    }

                    return Task.FromResult((0 < count));
                }
            }
            catch (Exception ex)
            {
                Logging.MySQLLogForEx(ex);
            }

            return Task.FromResult(false); ;
        }

        #endregion
    }

    /// <summary>Oracle に、文字列を NCLOB として渡す Dapper のパラメタ（#513・#514）</summary>
    /// <remarks>
    /// **Dapper は文字列のパラメタの型を指定しない**ので、ODP.NET は 4000 文字を超える値を例外で断る（`CmnStore.IsSearchable` の remarks）。
    /// **型（`OracleDbType.NClob`）を指定すれば、列（NCLOB）の大きさまで入る。**
    /// **NCLOB の列に、外から来た値を含む長い値を書くところ**（預けた要求・認可コード・refresh_token の保管）で使う。
    /// </remarks>
    public sealed class OracleNClob : SqlMapper.ICustomQueryParameter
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
}