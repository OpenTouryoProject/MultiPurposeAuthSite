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
//* クラス日本語名  ：CmnUserStore（ライブラリ）の 認証トークン・回復コード（net10.0 のみ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/30  玄人 幸道         新規（CmnUserStore.cs から partial に分割。#294）
//*  2026/10/30  玄人 幸道         回復コードで空のコードを断る・トークンを渡された user の一覧で扱う（読み直さない・重ねない）・INSERT / UPDATE を Execute で（#294）
//*  2026/10/30  玄人 幸道         トークンを、DB に入れた後で一覧に足す（#294）
//*  2026/11/02  玄人 幸道         回復コードの書き戻しを、読んだ値が一致するときだけにした（同時に使うと 2 回使えた。#316）
//*  2026/11/03  玄人 幸道         読み取りの失敗を握らず投げ直す。デッドロックの犠牲なら読み直す（#331）
//*  2026/12/18  玄人 幸道         回復コードを、PBKDF2（SecretHasher）のハッシュにして保管し、ハッシュで照合する。平文で保管したコードは照合に使わない（ASVS 5.0.0 6.5.2。#564）
//*  2026/12/20  玄人 幸道         STS 専用モードでも、影の行の 2FA のトークンを読み書きする（#595）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
#if NETFX
using MultiPurposeAuthSite.Entity;
#else
using MultiPurposeAuthSite;
#endif
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Password;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Data;
using System.Linq;
using System.Collections.Generic;

using System.Reflection;

#if NETFX
using Microsoft.AspNet.Identity;
#else
using Microsoft.AspNetCore.Identity;
#endif

using Dapper;

namespace MultiPurposeAuthSite.Data
{
    /// <summary>CmnUserStore（認証トークン・回復コード（net10.0 のみ））</summary>
    internal partial class CmnUserStore
    {
        #region Collection

        #region TotpTokens: IUser...

#if NETFX
#else
        #region Prerequisite private methods(CRUD)

        /// <summary>CreateTotpToken</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="loginProvider">string</param>
        /// <param name="name">string</param>
        /// <param name="value">string</param>
        /// <returns>IdentityUserToken(string)</returns>
        private static IdentityUserToken<string> CreateTotpToken(ApplicationUser user, string loginProvider, string name, string value)
        {
            // ストレージを直接、触らない。
            //OnlySts.STSOnly_M();

            return new IdentityUserToken<string>
            {
                UserId = user.Id,
                LoginProvider = loginProvider,
                Name = name,
                Value = value
            };
        }

        /// <summary>AddTotpTokenAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="token">IdentityUserToken(string)</param>
        /// <returns>－</returns>
        private static void AddTotpToken(ApplicationUser user, IdentityUserToken<string> token)
        {
            // 他テーブルのため、
            //OnlySts.STSOnly_M();
            //  **STS 専用モードでも使う**（影の行の子の表。#595）。

            // Debug
            Logging.MyDebugSQLTrace("★ : " +
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            try
            {
                switch (Config.UserStoreType)
                {
                    //case EnumUserStoreType.Memory:
                    //    break;

                    case EnumUserStoreType.SqlServer:
                    case EnumUserStoreType.ODPManagedDriver:
                    case EnumUserStoreType.PostgreSQL: // DMBMS Provider

                        using (IDbConnection cnn = DataAccess.CreateConnection())
                        {
                            cnn.Open();

                            switch (Config.UserStoreType)
                            {
                                case EnumUserStoreType.SqlServer:

                                    cnn.Execute(
                                        "INSERT INTO [TotpTokens] ([UserId], [LoginProvider], [Name], [Value]) " +
                                        "  VALUES (@UserId, @LoginProvider, @Name, @Value)",
                                        new { UserId = token.UserId, LoginProvider = token.LoginProvider, Name = token.Name, Value = token.Value, });

                                    break;

                                case EnumUserStoreType.ODPManagedDriver:

                                    cnn.Execute(
                                        "INSERT INTO \"TotpTokens\" (\"UserId\", \"LoginProvider\", \"Name\", \"Value\") " +
                                        "  VALUES (:UserId, :LoginProvider, :Name, :Value)",
                                        new { UserId = token.UserId, LoginProvider = token.LoginProvider, Name = token.Name, Value = token.Value, });

                                    break;

                                case EnumUserStoreType.PostgreSQL:

                                    cnn.Execute(
                                        "INSERT INTO \"totptokens\" (\"userid\", \"loginprovider\", \"name\", \"value\") " +
                                        "  VALUES (@UserId, @LoginProvider, @Name, @Value)",
                                        new { UserId = token.UserId, LoginProvider = token.LoginProvider, Name = token.Name, Value = token.Value, });

                                    break;
                            }
                        }

                        break;
                }

                //  **渡された user の一覧に足す**（#294）。**mem では、これが保存そのもの**（共有の実体）。
                //    以前は `FindById` で読み直していて、**DB では別の実体に足していた**（渡された user には見えなかった）。
                //    **DB に入れた後で足す**（入れられなかったときに、保存されていないトークンを見せない）。
                if (user.TotpTokens == null)
                {
                    user.TotpTokens = new List<IdentityUserToken<string>>();
                }

                user.TotpTokens.Add(token);
            }
            catch (Exception ex)
            {
                //  **書き込みの失敗は、握らない**（#300）。**ログに書いてから投げ直す。**
                Logging.MySQLLogForEx(ex);
                throw;
            }

            return;
        }

        /// <summary>FindTotpToken（**デッドロックの犠牲になったら、読み直す**。#331）</summary>
        /// <remarks>本体は `FindTotpTokenOnce`。</remarks>
        private static IdentityUserToken<string> FindTotpToken(ApplicationUser user, string loginProvider, string name)
        {
            return DataAccess.RetryOnDeadlock(() => CmnUserStore.FindTotpTokenOnce(user, loginProvider, name));
        }

        /// <summary>FindTotpToken</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="loginProvider">string</param>
        /// <param name="name">string</param>
        /// <returns>IdentityUserToken(string)</returns>
        private static IdentityUserToken<string> FindTotpTokenOnce(ApplicationUser user, string loginProvider, string name)
        {
            // 他テーブルのため、
            //OnlySts.STSOnly_M();
            //  **STS 専用モードでも使う**（影の行の子の表。#595）。

            // Debug
            Logging.MyDebugSQLTrace("★ : " +
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            try
            {
                switch (Config.UserStoreType)
                {
                    case EnumUserStoreType.Memory:
                        if (user.TotpTokens == null)
                        {
                            return null;
                        }
                        else
                        {
                            IdentityUserToken<string> token = user.TotpTokens.FirstOrDefault(
                                t => (t.LoginProvider == loginProvider && t.Name == name));
                            return token;
                        }

                    case EnumUserStoreType.SqlServer:
                    case EnumUserStoreType.ODPManagedDriver:
                    case EnumUserStoreType.PostgreSQL: // DMBMS Provider

                        using (IDbConnection cnn = DataAccess.CreateConnection())
                        {
                            cnn.Open();

                            IEnumerable<string> values = null;

                            switch (Config.UserStoreType)
                            {
                                case EnumUserStoreType.SqlServer:

                                    values = cnn.Query<string>(
                                        "SELECT [Value] FROM [TotpTokens] " +
                                        "  WHERE [UserId] = @UserId AND [LoginProvider] = @LoginProvider AND [Name] = @Name",
                                        new { UserId = user.Id, LoginProvider = loginProvider, Name = name, });

                                    break;

                                case EnumUserStoreType.ODPManagedDriver:

                                    values = cnn.Query<string>(
                                        "SELECT \"Value\" FROM \"TotpTokens\" " +
                                        "  WHERE \"UserId\" = :UserId AND \"LoginProvider\" = :LoginProvider AND \"Name\" = :Name",
                                        new { UserId = user.Id, LoginProvider = loginProvider, Name = name, });

                                    break;

                                case EnumUserStoreType.PostgreSQL:

                                    values = cnn.Query<string>(
                                        "SELECT \"value\" FROM \"totptokens\" " +
                                        "  WHERE \"userid\" = @UserId AND \"loginprovider\" = @LoginProvider AND \"name\" = @Name",
                                        new { UserId = user.Id, LoginProvider = loginProvider, Name = name, });

                                    break;
                            }

                            if (values.Count() != 0)
                            {
                                IdentityUserToken<string> token 
                                    = new IdentityUserToken<string>()
                                    {
                                        UserId = user.Id,
                                        LoginProvider = loginProvider,
                                        Name = name,
                                        Value = values.First()
                                    };

                                if (user.TotpTokens == null)
                                {
                                    user.TotpTokens = new List<IdentityUserToken<string>>();
                                }

                                //  **同じ組の古い物を外してから足す**（#294。以前は読むたびに重なっていた）。
                                for (int i = user.TotpTokens.Count - 1; i >= 0; i--)
                                {
                                    if (user.TotpTokens[i].LoginProvider == loginProvider
                                        && user.TotpTokens[i].Name == name)
                                    {
                                        user.TotpTokens.RemoveAt(i);
                                    }
                                }

                                user.TotpTokens.Add(token);

                                return token;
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

            return null;
        }

        /// <summary>UpdateTotpToken</summary>
        /// <param name="token">IdentityUserToken(string)</param>
        private static void UpdateTotpToken(IdentityUserToken<string> token)
        {
            // 他テーブルのため、
            //OnlySts.STSOnly_M();
            //  **STS 専用モードでも使う**（影の行の子の表。#595）。

            // Debug
            Logging.MyDebugSQLTrace("★ : " +
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            try
            {
                switch (Config.UserStoreType)
                {
                    case EnumUserStoreType.Memory:
                        // なにもしない（更新済みのため
                        //   **break が無く、下の DB の枝へ落ちていた**
                        //   （#294。mem ストアで回復コードを使うと 500 になった）。
                        break;

                    case EnumUserStoreType.SqlServer:
                    case EnumUserStoreType.ODPManagedDriver:
                    case EnumUserStoreType.PostgreSQL: // DMBMS Provider

                        using (IDbConnection cnn = DataAccess.CreateConnection())
                        {
                            cnn.Open();

                            switch (Config.UserStoreType)
                            {
                                case EnumUserStoreType.SqlServer:

                                    cnn.Execute(
                                        "UPDATE [TotpTokens] " +
                                        "  SET [Value] = @Value " +
                                        "  WHERE [UserId] = @UserId AND [LoginProvider] = @LoginProvider AND [Name] = @Name",
                                        new
                                        {
                                            UserId = token.UserId,
                                            LoginProvider = token.LoginProvider,
                                            Name = token.Name,
                                            Value = token.Value
                                        });

                                    break;

                                case EnumUserStoreType.ODPManagedDriver:

                                    cnn.Execute(
                                        "UPDATE \"TotpTokens\" " +
                                        "  SET \"Value\" = :Value " +
                                        "  WHERE \"UserId\" = :UserId AND \"LoginProvider\" = :LoginProvider AND \"Name\" = :Name",
                                        new
                                        {
                                            UserId = token.UserId,
                                            LoginProvider = token.LoginProvider,
                                            Name = token.Name,
                                            Value = token.Value
                                        });

                                    break;

                                case EnumUserStoreType.PostgreSQL:

                                    cnn.Execute(
                                        "UPDATE \"totptokens\" " +
                                        "  SET \"value\" = @Value " +
                                        "  WHERE \"userid\" = @UserId AND \"loginprovider\" = @LoginProvider AND \"name\" = @Name",
                                        new
                                        {
                                            UserId = token.UserId,
                                            LoginProvider = token.LoginProvider,
                                            Name = token.Name,
                                            Value = token.Value
                                        });

                                    break;
                            }
                        }

                        break;
                }
            }
            catch (Exception ex)
            {
                //  **書き込みの失敗は、握らない**（#300）。**ログに書いてから投げ直す。**
                Logging.MySQLLogForEx(ex);
                throw;
            }

            return;
        }

        /// <summary>RemoveTotpTokenAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="token">IdentityUserToken(string)</param>
        /// <returns>－</returns>
        private static void RemoveTotpToken(ApplicationUser user, IdentityUserToken<string> token)
        {
            // 他テーブルのため、
            //OnlySts.STSOnly_M();
            //  **STS 専用モードでも使う**（影の行の子の表。#595）。

            // Debug
            Logging.MyDebugSQLTrace("★ : " +
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            try
            {
                switch (Config.UserStoreType)
                {
                    case EnumUserStoreType.Memory:
                        // 下で、一覧から消す。
                        break;

                    case EnumUserStoreType.SqlServer:
                    case EnumUserStoreType.ODPManagedDriver:
                    case EnumUserStoreType.PostgreSQL: // DMBMS Provider

                        using (IDbConnection cnn = DataAccess.CreateConnection())
                        {
                            cnn.Open();

                            switch (Config.UserStoreType)
                            {
                                case EnumUserStoreType.SqlServer:

                                    cnn.Execute(
                                        "DELETE FROM [TotpTokens] " +
                                        "       WHERE [UserId] = @UserId AND [LoginProvider] = @LoginProvider AND [Name] = @Name",
                                        new { UserId = token.UserId, LoginProvider = token.LoginProvider, Name = token.Name, });

                                    break;

                                case EnumUserStoreType.ODPManagedDriver:

                                    cnn.Execute(
                                        "DELETE FROM \"TotpTokens\" " +
                                        "       WHERE \"UserId\" = :UserId AND \"LoginProvider\" = :LoginProvider AND \"Name\" = :Name",
                                        new { UserId = token.UserId, LoginProvider = token.LoginProvider, Name = token.Name, });

                                    break;

                                case EnumUserStoreType.PostgreSQL:

                                    cnn.Execute(
                                        "DELETE FROM \"totptokens\" " +
                                        "       WHERE \"userid\" = @UserId AND \"loginprovider\" = @LoginProvider AND \"name\" = @Name",
                                        new { UserId = token.UserId, LoginProvider = token.LoginProvider, Name = token.Name, });

                                    break;
                            }
                        }

                        break;
                }

                //  **渡された user の一覧から消す**（#294。mem では、これが保存そのもの）。
                //    以前は `FindById` で読み直していた（DB では、渡された user に残っていた）。
                user.TotpTokens?.Remove(token);
            }
            catch (Exception ex)
            {
                //  **書き込みの失敗は、握らない**（#300）。**ログに書いてから投げ直す。**
                Logging.MySQLLogForEx(ex);
                throw;
            }

            return;
        }

        #endregion

        #region IUserAuthenticationTokenStore

        /// <summary>SetTokenAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="loginProvider">string</param>
        /// <param name="name">string</param>
        /// <param name="value">string</param>
        public static void SetToken(ApplicationUser user, string loginProvider, string name, string value)
        {
            // ストレージを直接、触らない。
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace(
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            // DBMSからロードする場合は、userと関連付ける。
            IdentityUserToken<string> token = CmnUserStore.FindTotpToken(user, loginProvider, name);

            if (token == null)
            {
                
                CmnUserStore.AddTotpToken(user, // (2) Memory and DBMS
                    CmnUserStore.CreateTotpToken( // (1) Memory only
                        user, loginProvider, name, value));
            }
            else
            {
                token.Value = value; // (1) tokenを更新 (Memory)
                CmnUserStore.UpdateTotpToken(token); // (2) DBMS only
            }

            return;
        }

        /// <summary>GetTokenAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="loginProvider">string</param>
        /// <param name="name">string</param>
        /// <returns>Token</returns>
        public static string GetToken(ApplicationUser user, string loginProvider, string name)
        {
            // ストレージを直接、触らない。
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace(
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            IdentityUserToken<string> token = CmnUserStore.FindTotpToken(user, loginProvider, name);
            return token?.Value;
        }

        /// <summary>RemoveTokenAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="loginProvider">string</param>
        /// <param name="name">string</param>
        public static void RemoveToken(ApplicationUser user, string loginProvider, string name)
        {
            // ストレージを直接、触らない。
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace(
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            IdentityUserToken<string> token = CmnUserStore.FindTotpToken(user, loginProvider, name);

            if (token != null)
            {
                CmnUserStore.RemoveTotpToken(user, token);
            }

            return;
        }

        #endregion

        #region IUserTwoFactorRecoveryCodeStore

        /// <summary>InternalLoginProvider</summary>
        private static readonly string InternalLoginProvider = "[AspNetUserStore]";
        ///// <summary>AuthenticatorKeyTokenName</summary>
        //private static readonly string AuthenticatorKeyTokenName = "AuthenticatorKey";
        /// <summary>RecoveryCodeTokenName</summary>
        private static readonly string RecoveryCodeTokenName = "RecoveryCodes";

        /// <summary>CountCodesAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <returns>int</returns>
        public static int CountCodes(ApplicationUser user)
        {
            // ストレージを直接、触らない。
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace(
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            string mergedCodes = CmnUserStore.GetToken(user, CmnUserStore.InternalLoginProvider, CmnUserStore.RecoveryCodeTokenName) ?? "";

            //  **ハッシュの形のものだけを数える**（#564）。**平文で保管したコード（#564 の前に作ったもの）は使えない**ので数えない
            //    （残りが 0 なら、画面は作り直しを促す）。
            return CmnUserStore.SplitCodes(mergedCodes).Count(SecretHasher.IsHashedSecret);
        }

        /// <summary>つないだ回復コードを分ける</summary>
        /// <param name="mergedCodes">; でつないだ回復コード</param>
        /// <returns>回復コード（のハッシュ）</returns>
        private static string[] SplitCodes(string mergedCodes)
        {
            return (mergedCodes ?? "").Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
        }

        /// <summary>使った 1 つを除いた残り（ハッシュの形のものだけ）をつなぐ</summary>
        /// <param name="splitCodes">保管した回復コード（のハッシュ）</param>
        /// <param name="code">送られた回復コード</param>
        /// <param name="remaining">残りをつないだもの</param>
        /// <returns>送られたコードが、どれかのハッシュと一致したら true</returns>
        /// <remarks>
        /// **ハッシュで照合する**（#564）。**一致した 1 つだけを除く**（同じ値のハッシュが 2 つ在っても、1 回の使用で 1 つ）。
        /// **平文で保管したコードは、照合に使わず、ここで捨てる**（使えないものを残さない）。
        /// </remarks>
        private static bool TryRedeemFrom(string[] splitCodes, string code, out string remaining)
        {
            remaining = "";

            //  **組のコードは共通のソルトなので、件数によらず導出は 1 回**（`SecretHasher`）
            int matched = SecretHasher.IndexOfSecret(splitCodes, code);

            if (matched < 0)
            {
                return false;
            }

            remaining = string.Join(";",
                splitCodes.Where((hashed, i) => i != matched && SecretHasher.IsHashedSecret(hashed)));

            return true;
        }

        /// <summary>ReplaceCodesAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="recoveryCodes">IEnumerable(string)（平文。作ったばかりのコード）</param>
        /// <remarks>
        /// **1 つずつ、PBKDF2 のハッシュ（組に共通のソルト）にして保管する**（ASVS 5.0.0 6.5.2。`SecretHasher`。#564）。
        /// **以前は平文を ; でつないで保管した**ので、DB（`mem` の保管）を読める者は、回復コードをそのまま使えた。
        /// **列（`TotpTokens.Value`）は 2000 文字**（ハッシュは 1 つ 133 文字。10 件で 1,339 文字。以前の 128 文字には入らない）。
        /// </remarks>
        public static void ReplaceCodes(ApplicationUser user, IEnumerable<string> recoveryCodes)
        {
            // ストレージを直接、触らない。
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace(
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            string mergedCodes = string.Join(";", SecretHasher.HashSecrets(recoveryCodes));
            CmnUserStore.SetToken(user, CmnUserStore.InternalLoginProvider, CmnUserStore.RecoveryCodeTokenName, mergedCodes);
        }

        /// <summary>RedeemCodeAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="code">string</param>
        /// <returns>bool</returns>
        public static bool RedeemCode(ApplicationUser user, string code)
        {
            // ストレージを直接、触らない。
            //OnlySts.STSOnly_M();

            // Debug
            Logging.MyDebugSQLTrace(
                MethodBase.GetCurrentMethod().DeclaringType.FullName +
                "." + MethodBase.GetCurrentMethod().Name +
                Logging.GetParametersString(MethodBase.GetCurrentMethod().GetParameters()));

            //  **空のコードは断る**（#294）。
            //    **コードが 0 件だと `"".Split(';')` が `[""]` になり、空のコードが一致していた**
            //    （画面は `[Required]` で止めているが、ストアの側でも断る）。
            if (string.IsNullOrEmpty(code))
            {
                return false;
            }

            //  **mem は同じ物を共有するので、物でロックして、読みと書きを 1 回にする**（#316）。
            if (Config.UserStoreType == EnumUserStoreType.Memory)
            {
                lock (user)
                {
                    string memoryCodes = CmnUserStore.GetToken(user, InternalLoginProvider, RecoveryCodeTokenName) ?? "";

                    if (!CmnUserStore.TryRedeemFrom(CmnUserStore.SplitCodes(memoryCodes), code, out string memoryRemaining))
                    {
                        return false;
                    }

                    //  **残りはハッシュのまま書く**（`ReplaceCodes` はハッシュにするので通さない。#564）
                    CmnUserStore.SetToken(user, InternalLoginProvider, RecoveryCodeTokenName, memoryRemaining);
                    return true;
                }
            }

            //  **読んだ値が変わっていなければ書き戻す**（#316）。
            //    **以前は無条件で書き戻したので、同時に送ると、同じコードを 2 回使えた。**
            //    **負けたら読み直す。** 同じコードなら、もう無いので断る。別のコードなら、まだ使える。
            for (int i = 0; i < CmnUserStore.ConcurrencyRetryCount; i++)
            {
                string mergedCodes = CmnUserStore.GetToken(user, InternalLoginProvider, RecoveryCodeTokenName) ?? "";

                // ココで使用されたRecoveryCodeが削除される（ハッシュで照合する。#564）。
                if (!CmnUserStore.TryRedeemFrom(CmnUserStore.SplitCodes(mergedCodes), code, out string updatedCodes))
                {
                    return false;
                }

                if (CmnUserStore.TryReplaceRecoveryCodes(user, mergedCodes, updatedCodes))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>回復コードを、読んだ値が変わっていないときだけ書き換える</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="oldCodes">読んだ値</param>
        /// <param name="newCodes">書く値</param>
        /// <returns>書き換えたら true</returns>
        private static bool TryReplaceRecoveryCodes(ApplicationUser user, string oldCodes, string newCodes)
        {
            // 他テーブルのため、
            //OnlySts.STSOnly_M();
            //  **STS 専用モードでも使う**（影の行の子の表。#595）。

            try
            {
                using (IDbConnection cnn = DataAccess.CreateConnection())
                {
                    cnn.Open();

                    object param = new
                    {
                        UserId = user.Id,
                        LoginProvider = CmnUserStore.InternalLoginProvider,
                        Name = CmnUserStore.RecoveryCodeTokenName,
                        OldCodes = oldCodes,
                        NewCodes = newCodes
                    };

                    switch (Config.UserStoreType)
                    {
                        case EnumUserStoreType.SqlServer:

                            return 0 < cnn.Execute(
                                "UPDATE [TotpTokens] SET [Value] = @NewCodes " +
                                "  WHERE [UserId] = @UserId AND [LoginProvider] = @LoginProvider AND [Name] = @Name AND [Value] = @OldCodes",
                                param);

                        case EnumUserStoreType.ODPManagedDriver:

                            return 0 < cnn.Execute(
                                "UPDATE \"TotpTokens\" SET \"Value\" = :NewCodes " +
                                "  WHERE \"UserId\" = :UserId AND \"LoginProvider\" = :LoginProvider AND \"Name\" = :Name AND \"Value\" = :OldCodes",
                                param);

                        case EnumUserStoreType.PostgreSQL:

                            return 0 < cnn.Execute(
                                "UPDATE \"totptokens\" SET \"value\" = @NewCodes " +
                                "  WHERE \"userid\" = @UserId AND \"loginprovider\" = @LoginProvider AND \"name\" = @Name AND \"value\" = @OldCodes",
                                param);
                    }
                }
            }
            catch (Exception ex)
            {
                //  **書き込みの失敗は、握らない**（#300）。**ログに書いてから投げ直す。**
                Logging.MySQLLogForEx(ex);
                throw;
            }

            return false;
        }

        #endregion
#endif

        #endregion

        #endregion
    }
}