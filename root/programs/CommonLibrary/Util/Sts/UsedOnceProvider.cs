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
//* クラス名        ：UsedOnceProvider
//* クラス日本語名  ：使い切りの記録（一度使った値を、期限まで二度と通さない）の汎用の入れ物（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#585。使った 2FA のコードの記録に使う）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Log;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Data;
using System.Security.Cryptography;
using System.Text;

using Dapper;
using Newtonsoft.Json;

namespace MultiPurposeAuthSite.Util.Sts
{
    /// <summary>
    /// **使い切りの記録の、汎用の入れ物**（#585）。一度使った値を記録し、**期限まで二度と通さない**。
    /// </summary>
    /// <remarks>
    /// | | |
    /// |---|---|
    /// | **何を記録するか** | **名前の空間（`Kind`）と、値の指紋（`Id`）の組**。指紋は、値を組み立てる部品を JSON の配列にしてから SHA-256 の Base64url にしたもの（`CreateId`。43 文字） |
    /// | **どう判定するか** | **記録できたら初回、できなかったら 2 回目**（**読んでから書かない**。一度の書き込みで決める。`ClientAssertionProvider` と同じ） |
    /// | **いつまで持つか** | **呼び出し側が決める期限（`KeepUntil`）まで**。値が通らなくなる時刻より後にする |
    /// | **いつ消すか** | **書き込みのついでに、5 分に 1 回**（常駐の仕組みを増やさない） |
    ///
    /// - **名前の空間で、用途を分ける**（同じ指紋が、ほかの用途の記録と混ざらない）。**名前の空間は 32 文字まで**
    /// - **記録できない（表が無い・繋がらない）なら、2 回目と同じに扱う**（使い回しを止められないので、通さない）
    /// - **`mem` はプロセスごと**（複数のインスタンスで止めるのは、DB のストアのとき）
    /// - **表は `UsedOnce`**（`Create_UserStore.sql`）。**既に配備された DB には、表を足すこと**（`13_CONFIGURATION.md`）
    /// - 既存の使い切りの記録（`ClientAssertionProvider`・`DPoPProofProvider`・CIBA の `jti`）は、まだ別の表に在る（移すのは #585 の後の Issue）
    /// </remarks>
    public static class UsedOnceProvider
    {
        #region mem の入れ物

        /// <summary>mem のときの入れ物（名前の空間と指紋 → 持つ期限）</summary>
        private static ConcurrentDictionary<string, DateTime>
            Records = new ConcurrentDictionary<string, DateTime>(StringComparer.Ordinal);

        #endregion

        #region 公開

        /// <summary>名前の空間の最大の長さ（列の幅）</summary>
        public const int MaxLengthOfKind = 32;

        /// <summary>値を組み立てる部品から、指紋を作る</summary>
        /// <param name="parts">部品（どれも空でないこと）</param>
        /// <returns>指紋（BASE64URL(SHA-256)。43 文字）。部品が無い・空のものが在れば空</returns>
        /// <remarks>
        /// **JSON の配列にしてから指紋にする**（区切りの文字を部品が含んでも、別の組と同じにならない）。
        /// </remarks>
        public static string CreateId(params string[] parts)
        {
            if (parts == null || parts.Length == 0)
            {
                return "";
            }

            foreach (string part in parts)
            {
                if (string.IsNullOrEmpty(part))
                {
                    return "";
                }
            }

            byte[] bytes = Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(parts));

            using (SHA256 sha = SHA256.Create())
            {
                return Convert.ToBase64String(sha.ComputeHash(bytes))
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_');
            }
        }

        /// <summary>この値を初めて使ったことを記録する</summary>
        /// <param name="kind">名前の空間（用途。32 文字まで）</param>
        /// <param name="id">指紋（`CreateId`）</param>
        /// <param name="keepUntil">持つ期限（この機械の時刻）</param>
        /// <returns>**初めてなら true。** **2 回目、または記録できなければ false**</returns>
        public static bool TryRecord(string kind, string id, DateTime keepUntil)
        {
            if (string.IsNullOrEmpty(kind) || UsedOnceProvider.MaxLengthOfKind < kind.Length
                || string.IsNullOrEmpty(id))
            {
                // **記録できない**ので、通さない。
                return false;
            }

            // 期限を過ぎた行を、間隔を空けてまとめて消す
            UsedOnceProvider.SweepIfNeeded();

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    return UsedOnceProvider.Records.TryAdd(UsedOnceProvider.MemoryKey(kind, id), keepUntil);

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    try
                    {
                        using (IDbConnection cnn = DataAccess.CreateConnection())
                        {
                            cnn.Open();

                            try
                            {
                                string p = UsedOnceProvider.Prefix();

                                cnn.Execute(
                                    "INSERT INTO " + UsedOnceProvider.TableName()
                                    + " (" + UsedOnceProvider.Column("Kind") + ", " + UsedOnceProvider.Column("Id")
                                    + ", " + UsedOnceProvider.Column("KeepUntil") + ")"
                                    + " VALUES (" + p + "Kind, " + p + "Id, " + p + "KeepUntil)",
                                    new { Kind = kind, Id = id, KeepUntil = keepUntil });

                                return true;
                            }
                            catch (Exception ex)
                            {
                                //  **主キーの違反なら 2 回目**である（狙いどおり）。**方言ごとの例外の型で見分けない — 行が在るかで見分ける。**
                                if (UsedOnceProvider.Exists(cnn, kind, id))
                                {
                                    return false;
                                }

                                //  **それ以外の失敗**（表が無い）。**記録できない ＝ 使い回しを止められない**ので、通さない。
                                Logging.MyOperationTrace(string.Format(
                                    "The used-once record could not be written. ({0}: {1})", kind, ex.GetType().Name));

                                return false;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        //  **繋がらない**。記録できないので、通さない。
                        Logging.MyOperationTrace(string.Format(
                            "The used-once record could not be written. ({0}: {1})", kind, ex.GetType().Name));

                        return false;
                    }
            }

            return false;
        }

        #endregion

        #region 掃除

        /// <summary>前回まとめて消した時刻</summary>
        private static DateTime LastSweep = DateTime.MinValue;

        /// <summary>まとめて消す間隔</summary>
        private static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(5);

        /// <summary>掃除の間隔を測るための錠</summary>
        private static readonly object SweepLock = new object();

        /// <summary>間隔を過ぎていたら、期限を過ぎた行をまとめて消す</summary>
        private static void SweepIfNeeded()
        {
            DateTime now = DateTime.Now;

            lock (UsedOnceProvider.SweepLock)
            {
                if (now - UsedOnceProvider.LastSweep < UsedOnceProvider.SweepInterval)
                {
                    return;
                }

                UsedOnceProvider.LastSweep = now;
            }

            try
            {
                switch (Config.UserStoreType)
                {
                    case EnumUserStoreType.Memory:

                        foreach (KeyValuePair<string, DateTime> kv in UsedOnceProvider.Records)
                        {
                            if (kv.Value < now)
                            {
                                UsedOnceProvider.Records.TryRemove(kv.Key, out DateTime _);
                            }
                        }

                        break;

                    case EnumUserStoreType.SqlServer:
                    case EnumUserStoreType.ODPManagedDriver:
                    case EnumUserStoreType.PostgreSQL: // DMBMS

                        using (IDbConnection cnn = DataAccess.CreateConnection())
                        {
                            cnn.Open();

                            cnn.Execute(
                                "DELETE FROM " + UsedOnceProvider.TableName()
                                + " WHERE " + UsedOnceProvider.Column("KeepUntil")
                                + " < " + UsedOnceProvider.Prefix() + "Now",
                                new { Now = now });
                        }

                        break;
                }
            }
            catch (Exception ex)
            {
                //  **掃除に失敗しても、要求は止めない**（残った行は「2 回目」と言うだけ）。
                Logging.MyOperationTrace(string.Format(
                    "The used-once records could not be swept. ({0})", ex.GetType().Name));
            }
        }

        #endregion

        #region private

        /// <summary>mem の入れ物の鍵（名前の空間と指紋。指紋は Base64url なので、改行を含まない）</summary>
        /// <param name="kind">名前の空間</param>
        /// <param name="id">指紋</param>
        /// <returns>鍵</returns>
        private static string MemoryKey(string kind, string id)
        {
            return kind + "\n" + id;
        }

        /// <summary>行が在るか</summary>
        /// <param name="cnn">接続（挿入に失敗した接続をそのまま使う）</param>
        /// <param name="kind">名前の空間</param>
        /// <param name="id">指紋</param>
        /// <returns>在れば true</returns>
        private static bool Exists(IDbConnection cnn, string kind, string id)
        {
            try
            {
                string p = UsedOnceProvider.Prefix();

                return cnn.ExecuteScalar<int?>(
                    "SELECT 1 FROM " + UsedOnceProvider.TableName()
                    + " WHERE " + UsedOnceProvider.Column("Kind") + " = " + p + "Kind"
                    + " AND " + UsedOnceProvider.Column("Id") + " = " + p + "Id",
                    new { Kind = kind, Id = id }).HasValue;
            }
            catch
            {
                // 読めないなら、在ることを確かめられない（呼び出し側が通さない）。
                return false;
            }
        }

        /// <summary>表の名前（方言）</summary>
        /// <returns>表の名前</returns>
        private static string TableName()
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.SqlServer: return "[UsedOnce]";
                case EnumUserStoreType.ODPManagedDriver: return "\"UsedOnce\"";
                case EnumUserStoreType.PostgreSQL: return "\"usedonce\"";
            }

            return "";
        }

        /// <summary>列の名前（方言）</summary>
        /// <param name="name">列の名前（Kind・Id・KeepUntil）</param>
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

        /// <summary>パラメタの接頭辞（方言。Oracle だけ `:`）</summary>
        /// <returns>接頭辞</returns>
        private static string Prefix()
        {
            return (Config.UserStoreType == EnumUserStoreType.ODPManagedDriver) ? ":" : "@";
        }

        #endregion
    }
}
