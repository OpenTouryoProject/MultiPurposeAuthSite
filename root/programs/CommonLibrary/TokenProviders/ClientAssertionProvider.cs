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
//* クラス名        ：ClientAssertionProvider
//* クラス日本語名  ：使ったクライアント認証の JWT（client_assertion）を記録して、使い回しを断る（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規（OIDC Core 1.0 §9。#472）
//*  2026/12/13  玄人 幸道         ID 連携（SAML2）の使った応答の記録にも使い回すことを書いた（#533）
//*  2026/12/15  玄人 幸道         JWT Bearer のグラントの assertion にも当てることを remarks に書いた（#550）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Log;

using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Data;
using System.Security.Cryptography;
using System.Text;

using Dapper;
using Newtonsoft.Json;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>
    /// 使ったクライアント認証の JWT（`client_assertion`）を記録して、**使い回しを断る**（#472）。
    /// </summary>
    /// <remarks>
    /// **OpenID Connect Core 1.0 §9**（`client_secret_jwt`・`private_key_jwt`）：
    /// 「These tokens MUST only be used once, unless conditions for reuse were negotiated between the parties」。
    /// **以前は記録しておらず、同じ JWT で `exp` まで何度でも認証できた**（#294 で、RFC 7523 §3 の MAY として見送っていた）。
    ///
    /// | | |
    /// |---|---|
    /// | **何を記録するか** | **`iss` と `jti` の組の指紋**（`CreateId`。JSON の配列にしてから SHA-256 の Base64url。43 文字） |
    /// | **いつ記録するか** | **認証に通った後**（署名・`iss`・`sub`・`aud`・期限・登録の方法を確かめた後）。**壊れた JWT で `jti` を焼かせない** |
    /// | **どう判定するか** | **記録できたら初回、できなかったら 2 回目**（読んでから書かない。`DPoPProofProvider` と同じ） |
    /// | **いつまで持つか** | **JWT の `exp` まで**（`exp` を過ぎた JWT は、記録が無くても検証で断られる。**`exp` に時計のずれの許容は無い**。Open棟梁 の `JwtAssertion.Verify`） |
    ///
    /// - **`iss` と組にする**：`jti` の値はクライアントが決めるので、`jti` だけを鍵にすると、クライアントが互いを塞げる（`DPoPProofProvider` の `jkt` と同じ理由）
    /// - **指紋にする**：`jti` は長さに上限が無い（列に収まらない）
    /// - **表が無い配備では、`private_key_jwt` で認証できなくなる**（記録できない ＝ 使い回しを止められないので、通さない）。`Create_UserStore.sql` の表を足すこと
    /// - **JWT Bearer のグラントの `assertion`（RFC 7523 §2.1）にも、`jti` が在れば当てる**（`CmnEndpoints.TryUseJwtBearerAssertionOnce`。同じ記録なので、クライアント認証に使った JWT をグラントに流用できない。RFC 8725 §2.8。#550）。
    ///   **`jti` の無い `assertion` は記録せずに受ける**（RFC 7523 §3 の 7 は MAY。#472 では当てるのを見送っていた）
    /// - **ID 連携（SAML2）の使った応答の記録にも使い回す**（`SamlProviders.IdFederationSaml2Replay`。送った要求の ID を、名前の空間を分けた指紋で記録する。DDL を変えないため。#533）
    /// </remarks>
    public class ClientAssertionProvider
    {
        #region mem の入れ物

        /// <summary>mem のときの入れ物（指紋 → 持つ期限）</summary>
        private static ConcurrentDictionary<string, DateTime>
            Assertions = new ConcurrentDictionary<string, DateTime>(StringComparer.Ordinal);

        #endregion

        #region 公開

        /// <summary>`iss` と `jti` の組の指紋を作る</summary>
        /// <param name="iss">iss（client_id）</param>
        /// <param name="jti">jti</param>
        /// <returns>指紋（BASE64URL(SHA-256)。43 文字）。どちらかが空なら空</returns>
        /// <remarks>
        /// **JSON の配列にしてから指紋にする**（区切りの文字を値が含んでも、別の組と同じにならない）。
        /// </remarks>
        public static string CreateId(string iss, string jti)
        {
            if (string.IsNullOrEmpty(iss) || string.IsNullOrEmpty(jti))
            {
                return "";
            }

            byte[] bytes = Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(new string[] { iss, jti }));

            using (SHA256 sha = SHA256.Create())
            {
                return Convert.ToBase64String(sha.ComputeHash(bytes))
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_');
            }
        }

        /// <summary>`exp` の後も記録を持つ秒（`KeepUntil`）</summary>
        public const long KeepMarginSeconds = 60;

        /// <summary>`exp`（UNIX 時間の秒）を、行を持つ期限（この機械の時刻）にする</summary>
        /// <param name="exp">exp（小数の NumericDate も受ける）</param>
        /// <returns>期限</returns>
        /// <remarks>
        /// - **`exp` の 60 秒後まで持つ**（`KeepMarginSeconds`）。**部品の検証は `exp` と同じ秒も通し**（`CmnJwtToken.VerifyExpClaim`）、
        ///   **DB を共有するサーバの時計は少しずれうる**ので、`exp` ちょうどで消すと、その間に使い回せる
        /// - **表せない遠い未来は、表せる最後の時刻にする**（例外にしない。**短くはしない**：短くすると、消した後に使い回せる）
        /// </remarks>
        public static DateTime KeepUntil(double exp)
        {
            //  **9999-12-30T00:00:00Z**（UTC の最後の時刻にすると、時差を足した手元の時刻が `DateTime` に収まらない）。
            const long max = 253402128000;

            long seconds = (exp >= max - ClientAssertionProvider.KeepMarginSeconds)
                ? max : (long)Math.Ceiling(Math.Max(exp, 0)) + ClientAssertionProvider.KeepMarginSeconds;

            return DateTimeOffset.FromUnixTimeSeconds(seconds).LocalDateTime;
        }

        /// <summary>この JWT を初めて使ったことを記録する</summary>
        /// <param name="id">指紋（`CreateId`）</param>
        /// <param name="keepUntil">持つ期限（`KeepUntil`）</param>
        /// <returns>**初めてなら true。** **2 回目、または記録できなければ false**</returns>
        public static bool TryRecord(string id, DateTime keepUntil)
        {
            if (string.IsNullOrEmpty(id))
            {
                // **指紋が作れなかった** ＝ **記録できない**ので、通さない。
                return false;
            }

            // 期限を過ぎた行を、間隔を空けてまとめて消す
            ClientAssertionProvider.SweepIfNeeded();

            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.Memory:

                    return ClientAssertionProvider.Assertions.TryAdd(id, keepUntil);

                case EnumUserStoreType.SqlServer:
                case EnumUserStoreType.ODPManagedDriver:
                case EnumUserStoreType.PostgreSQL: // DMBMS

                    using (IDbConnection cnn = DataAccess.CreateConnection())
                    {
                        cnn.Open();

                        try
                        {
                            string p = ClientAssertionProvider.Prefix();

                            cnn.Execute(
                                "INSERT INTO " + ClientAssertionProvider.TableName()
                                + " (" + ClientAssertionProvider.IdColumn() + ", " + ClientAssertionProvider.KeepUntilColumn() + ")"
                                + " VALUES (" + p + "Id, " + p + "KeepUntil)",
                                new { Id = id, KeepUntil = keepUntil });

                            return true;
                        }
                        catch (Exception ex)
                        {
                            //  **主キーの違反なら 2 回目**である（狙いどおり）。**方言ごとの例外の型で見分けない — 行が在るかで見分ける。**
                            if (ClientAssertionProvider.Exists(cnn, id))
                            {
                                return false;
                            }

                            //  **それ以外の失敗**（表が無い・繋がらない）。**記録できない ＝ 使い回しを止められない**ので、通さない。
                            Logging.MyOperationTrace(string.Format(
                                "The client assertion could not be recorded. ({0})", ex.GetType().Name));

                            return false;
                        }
                    }
            }

            return false;
        }

        #endregion

        #region 掃除

        /// <summary>前回まとめて消した時刻</summary>
        private static DateTime LastSweep = DateTime.MinValue;

        /// <summary>まとめて消す間隔</summary>
        /// <remarks>
        /// **常駐の仕組みを増やさず、書き込みのついでに消す**（`DPoPProofProvider` と同じ流儀）。
        /// **掃除が遅れて行が残っても、断りが増える方に転ぶだけ**（`jti` は JWT ごとに新しくする値）。
        /// </remarks>
        private static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(5);

        /// <summary>掃除の間隔を測るための錠</summary>
        private static readonly object SweepLock = new object();

        /// <summary>間隔を過ぎていたら、期限を過ぎた行をまとめて消す</summary>
        private static void SweepIfNeeded()
        {
            DateTime now = DateTime.Now;

            lock (ClientAssertionProvider.SweepLock)
            {
                if (now - ClientAssertionProvider.LastSweep < ClientAssertionProvider.SweepInterval)
                {
                    return;
                }

                ClientAssertionProvider.LastSweep = now;
            }

            try
            {
                switch (Config.UserStoreType)
                {
                    case EnumUserStoreType.Memory:

                        foreach (KeyValuePair<string, DateTime> kv in ClientAssertionProvider.Assertions)
                        {
                            if (kv.Value < now)
                            {
                                ClientAssertionProvider.Assertions.TryRemove(kv.Key, out DateTime _);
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
                                "DELETE FROM " + ClientAssertionProvider.TableName()
                                + " WHERE " + ClientAssertionProvider.KeepUntilColumn()
                                + " < " + ClientAssertionProvider.Prefix() + "Now",
                                new { Now = now });
                        }

                        break;
                }
            }
            catch (Exception ex)
            {
                //  **掃除に失敗しても、要求は止めない**（残った行は「2 回目」と言うだけ）。
                Logging.MyOperationTrace(string.Format(
                    "The client assertion ledger could not be swept. ({0})", ex.GetType().Name));
            }
        }

        #endregion

        #region private（方言）

        /// <summary>行が在るか</summary>
        /// <param name="cnn">接続（挿入に失敗した接続をそのまま使う）</param>
        /// <param name="id">指紋</param>
        /// <returns>在れば true</returns>
        private static bool Exists(IDbConnection cnn, string id)
        {
            try
            {
                return cnn.ExecuteScalar<int?>(
                    "SELECT 1 FROM " + ClientAssertionProvider.TableName()
                    + " WHERE " + ClientAssertionProvider.IdColumn()
                    + " = " + ClientAssertionProvider.Prefix() + "Id",
                    new { Id = id }).HasValue;
            }
            catch
            {
                // 読めないなら、在ることを確かめられない（呼び出し側が通さない）。
                return false;
            }
        }

        /// <summary>表の名前（方言）</summary>
        private static string TableName()
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.SqlServer: return "[ClientAssertion]";
                case EnumUserStoreType.ODPManagedDriver: return "\"ClientAssertion\"";
                case EnumUserStoreType.PostgreSQL: return "\"clientassertion\"";
            }

            return "";
        }

        /// <summary>指紋の列（方言）</summary>
        private static string IdColumn()
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.SqlServer: return "[AssertionId]";
                case EnumUserStoreType.ODPManagedDriver: return "\"AssertionId\"";
                case EnumUserStoreType.PostgreSQL: return "\"assertionid\"";
            }

            return "";
        }

        /// <summary>持つ期限の列（方言）</summary>
        private static string KeepUntilColumn()
        {
            switch (Config.UserStoreType)
            {
                case EnumUserStoreType.SqlServer: return "[KeepUntil]";
                case EnumUserStoreType.ODPManagedDriver: return "\"KeepUntil\"";
                case EnumUserStoreType.PostgreSQL: return "\"keepuntil\"";
            }

            return "";
        }

        /// <summary>パラメタの接頭辞（方言。Oracle だけ `:`）</summary>
        private static string Prefix()
        {
            return (Config.UserStoreType == EnumUserStoreType.ODPManagedDriver) ? ":" : "@";
        }

        #endregion
    }
}