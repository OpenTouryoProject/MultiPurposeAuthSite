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
//* クラス名        ：CustomPasswordHasher
//* クラス日本語名  ：CustomPasswordHasher（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/04/24  西野 大介         新規
//*  2026/09/27  玄人 幸道         旧形式（GetPasswordHashV1）の呼び出しの警告を抑止（#242）
//*  2026/12/18  玄人 幸道         新しく作るハッシュを PBKDF2（GetPasswordHashV3）にし、古い形は照合して置き換えを求める（#575）
//**********************************************************************************

using System;

#if NETFX
using Microsoft.AspNet.Identity;
#else
using Microsoft.AspNetCore.Identity;
#endif

using Touryo.Infrastructure.Public.Security;
using Touryo.Infrastructure.Public.Security.Pwd;

/// <summary>MultiPurposeAuthSite.Password</summary>
namespace MultiPurposeAuthSite.Password
{
    /// <summary>
    /// CustomPasswordHasher
    /// </summary>
    /// <remarks>
    /// **新しく作るハッシュは、Open棟梁 の `GetPasswordHashV3`（PBKDF2-HMAC-SHA512・210,000 回・ソルト 16 バイト。OpenTouryo#830）**（#575）。
    /// **保管の形は PHC string format**（`$pbkdf2-sha512$i=210000$ソルト$ハッシュ`。133 文字）で、**回数は設定で変えない**（人の判断。配備で弱めさせない）。
    /// **ただし `IsDebug` の配備（mem のストアを含む）だけ、部品の下限の 1,000 回にする**（E2E の通しの時間。人の判断。`SecretHasher.Iterations`）。
    ///
    /// **以前の `$2$`（`GetPasswordHashV2` の鍵付き版）は、ストレッチが HMAC の鍵の導出だけにかかり、**
    /// **パスワードには HMAC が 1 回かかるだけで、総当たりに耐えなかった**（OWASP ASVS 5.0.0 11.4.2。#575）。
    /// **古い形（`$0$`・`$1$`・`$2$`、ほかの方式・今より少ない回数の PBKDF2）も照合し、一致したら `SuccessRehashNeeded` を返す。**
    /// 置き換えは、照合する側（`UserManagerCore`・`ApplicationUserManager`・ROPC）が行う。
    /// </remarks>
#if NETFX
    public class CustomPasswordHasher : IPasswordHasher
#else
    public class CustomPasswordHasher<TUser> : PasswordHasher<TUser> where TUser : class
#endif
    {
        /// <summary>PBKDF2 の形の接頭辞</summary>
        private const string Pbkdf2Prefix = "$pbkdf2-";

        /// <summary>
        /// PasswordをHashedPasswordに変換する。
        /// </summary>
#if NETFX
        /// <param name="password">password</param>
        /// <returns>hashedPassword</returns>
        public string HashPassword(string password)
#else
        /// <param name="user">ApplicationUser</param>
        /// <param name="password">password</param>
        /// <returns>hashedPassword</returns>
        public override string HashPassword(TUser user, string password)
#endif
        {
            // **PBKDF2（GetPasswordHashV3）の SHA512・ソルト 16 バイト。回数は配備で決まる**
            // （本番 210,000 回・IsDebug は 1,000 回。SecretHasher.Iterations。#575）
            return GetPasswordHashV3.GetSaltedPassword(password ?? "",
                GetPasswordHashV3.DefaultHashAlgorithm, SecretHasher.Iterations, GetPasswordHashV3.DefaultSaltLength);
        }

        /// <summary>
        /// providedPasswordとhashedPasswordを比較検証する。
        /// </summary>
#if NETFX
        /// <param name="hashedPassword">hashedPassword</param>
        /// <param name="providedPassword">providedPassword</param>
        /// <returns>検証結果</returns>
        public PasswordVerificationResult VerifyHashedPassword(
            string hashedPassword, string providedPassword)
#else
        /// <param name="user">ApplicationUser</param>
        /// <param name="hashedPassword">hashedPassword</param>
        /// <param name="providedPassword">providedPassword</param>
        /// <returns>検証結果</returns>
        public override PasswordVerificationResult VerifyHashedPassword(
            TUser user, string hashedPassword, string providedPassword)
#endif
        {
            if (string.IsNullOrEmpty(hashedPassword))
            {
                // 外部ログインのみの（ローカル・パスワードが存在しない）状態
                return PasswordVerificationResult.Failed;
            }

            providedPassword = providedPassword ?? "";

            // バージョン情報を見て振り分ける
            if (hashedPassword.StartsWith(Pbkdf2Prefix, StringComparison.Ordinal))
            {
                if (!GetPasswordHashV3.EqualSaltedPassword(providedPassword, hashedPassword))
                {
                    return PasswordVerificationResult.Failed;
                }

                // **ほかの方式・今より少ない回数なら、今の形に置き換えてもらう**（#575。多い回数は下げない）
                return SecretHasher.IsCurrent(hashedPassword)
                    ? PasswordVerificationResult.Success
                    : PasswordVerificationResult.SuccessRehashNeeded;
            }

            bool legacy;

            if (hashedPassword.StartsWith("$0$", StringComparison.Ordinal))
            {
                // テスト用 Version 0（平文）
                legacy = hashedPassword.Substring(4) == providedPassword;
            }
#if NETFX
            else if (hashedPassword.StartsWith("$1$", StringComparison.Ordinal))
            {
                // Version 1
                // **旧形式（CS0618）を承知の上で呼ぶ**（#242）。
                //   ver 01-20 以前に作られたハッシュの照合に要る経路なので、警告だけを抑止する。
#pragma warning disable 618
                legacy = GetPasswordHashV1.EqualSaltedPassword(
                    providedPassword,
                    hashedPassword.Substring(4),
                    (EnumHashAlgorithm)EnumKeyedHashAlgorithm.MACTripleDES);
#pragma warning restore 618
            }
#endif
            else if (hashedPassword.StartsWith("$2$", StringComparison.Ordinal))
            {
                // Version 2（鍵付きの HMACSHA512。#575 の前の形）
                legacy = GetPasswordHashV2.EqualSaltedPassword(
                    providedPassword,
                    hashedPassword.Substring(4),
                    EnumKeyedHashAlgorithm.HMACSHA512);
            }
            else
            {
                return PasswordVerificationResult.Failed;
            }

            if (!legacy)
            {
                // **古い形の失敗にも、今の形の照合と同じだけ時間を掛ける**（結果は使わない）。
                //   古い形の照合は桁違いに速いので、応答の速さで「置き換え前の利用者が居る」ことを分からせない
                //   （居ない利用者にも今の形で照合する。#294。#575 の別モデルのレビュー）。
                //   一致したときは、呼ぶ側が今の形で作り直すので、掛けなくても速くはならない。
                GetPasswordHashV3.GetSaltedPassword(providedPassword,
                    GetPasswordHashV3.DefaultHashAlgorithm, SecretHasher.Iterations, GetPasswordHashV3.DefaultSaltLength);

                return PasswordVerificationResult.Failed;
            }

            // **古い形は、一致したら今の形に置き換えてもらう**（#575）
            return PasswordVerificationResult.SuccessRehashNeeded;
        }
    }
}
