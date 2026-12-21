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
//* クラス名        ：AdministratorUserDirectory
//* クラス日本語名  ：STS 専用モードの既定の外のストア（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/20  玄人 幸道         新規（#595）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using System;
using System.Security.Cryptography;
using System.Text;

namespace MultiPurposeAuthSite.Data
{
    /// <summary>
    /// STS 専用モードの既定の外のストア：設定の管理者（`AdministratorUID`・`AdministratorPWD`）だけを返す（#595）
    /// </summary>
    /// <remarks>
    /// **雛形のテスト用の実装**（#594 までの `CmnUserStore` の「テスト用のコード」を移した）。
    /// **配備では、LDAP などを引く実装に差し替える**（設定 `ExternalUserDirectoryType`。`IExternalUserDirectory`）。
    ///
    /// - **識別子は、`AdministratorUID` から決める固定の値**（GUID の形）。**サインインし直しても変わらない**ので、`sub` も変わらない
    ///   （#594 までは、引くたびに新しい Id の利用者を作り、サインインのたびに `sub` が変わっていた。#595）
    /// - **利用者名（`AdministratorUID` の `@` の前）とメアド（`AdministratorUID`）で引ける**（#594）。
    ///   比べ方は #594 のまま（net48 は大文字小文字を区別し、net10.0 は区別しない。net10.0 は正規化した値が来る）
    /// - **パスワードは `AdministratorPWD` と、時間を揃えて比べる**
    /// </remarks>
    public sealed class AdministratorUserDirectory : IExternalUserDirectory
    {
        /// <summary>識別子を決めるときに、`AdministratorUID` の前に付ける値</summary>
        private const string IdSeed = "MultiPurposeAuthSite/AdministratorUserDirectory/";

        /// <inheritdoc/>
        public ExternalUser FindById(string id)
        {
            ExternalUser admin = AdministratorUserDirectory.Administrator();

            return (admin != null && string.Equals(id, admin.Id, StringComparison.OrdinalIgnoreCase)) ? admin : null;
        }

        /// <inheritdoc/>
        /// <remarks>**メアドでも引く**のは、#151 より前の互換である（#594）。</remarks>
        public ExternalUser FindByName(string userName)
        {
            return AdministratorUserDirectory.Matches(userName, byEmail: false)
                ? AdministratorUserDirectory.Administrator() : null;
        }

        /// <inheritdoc/>
        public ExternalUser FindByEmail(string email)
        {
            return AdministratorUserDirectory.Matches(email, byEmail: true)
                ? AdministratorUserDirectory.Administrator() : null;
        }

        /// <inheritdoc/>
        public bool CheckPassword(ExternalUser user, string password)
        {
            ExternalUser admin = AdministratorUserDirectory.Administrator();
            string expected = Config.AdministratorPWD;

            if (admin == null || user == null || !string.Equals(user.Id, admin.Id, StringComparison.Ordinal)
                || string.IsNullOrEmpty(expected) || password == null)
            {
                return false;
            }

            //  **時間を揃えて比べる**（長さの違いも、ハッシュにしてから比べるので漏らさない）
            using (SHA256 sha = SHA256.Create())
            {
                byte[] a = sha.ComputeHash(Encoding.UTF8.GetBytes(password));
                byte[] b = sha.ComputeHash(Encoding.UTF8.GetBytes(expected));
                int diff = 0;

                for (int i = 0; i < a.Length; i++)
                {
                    diff |= a[i] ^ b[i];
                }

                return diff == 0;
            }
        }

        /// <summary>設定の管理者（`AdministratorUID` が空なら null）</summary>
        /// <returns>ExternalUser</returns>
        private static ExternalUser Administrator()
        {
            string uid = Config.AdministratorUID;

            if (string.IsNullOrEmpty(uid))
            {
                return null;
            }

            return new ExternalUser()
            {
                Id = AdministratorUserDirectory.IdOf(uid),
                UserName = UserIdentifier.UserNameFromEmail(uid),
                Email = uid,
                EmailConfirmed = true
            };
        }

        /// <summary>`AdministratorUID` から、固定の識別子（GUID の形）を決める</summary>
        /// <param name="uid">AdministratorUID</param>
        /// <returns>識別子</returns>
        /// <remarks>**大文字小文字を区別しない**（同じメアドなら、書き方によらず同じ識別子）。</remarks>
        internal static string IdOf(string uid)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(
                    AdministratorUserDirectory.IdSeed + uid.ToUpperInvariant()));
                byte[] bytes = new byte[16];
                Array.Copy(hash, bytes, 16);

                return new Guid(bytes).ToString();
            }
        }

        /// <summary>入力が、設定の管理者を指すか</summary>
        /// <param name="value">利用者名かメアド</param>
        /// <param name="byEmail">メアドで引くなら true（メアドだけと比べる）。利用者名で引くなら false（利用者名とメアドの両方と比べる）</param>
        /// <returns>指すなら true</returns>
        private static bool Matches(string value, bool byEmail)
        {
            string uid = Config.AdministratorUID;

            if (string.IsNullOrEmpty(value) || string.IsNullOrEmpty(uid))
            {
                return false;
            }

#if NETFX
            StringComparison comparison = StringComparison.Ordinal;
#else
            StringComparison comparison = StringComparison.OrdinalIgnoreCase;
#endif

            if (string.Equals(value, uid, comparison))
            {
                return true;
            }

            return !byEmail && string.Equals(value, UserIdentifier.UserNameFromEmail(uid), comparison);
        }
    }
}
