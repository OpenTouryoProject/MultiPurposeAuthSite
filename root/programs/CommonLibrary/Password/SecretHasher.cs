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
//* クラス名        ：SecretHasher
//* クラス日本語名  ：パスワードでない秘密（回復コード）のハッシュ
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規（2FA の回復コードを、PBKDF2（Open棟梁 の GetPasswordHashV3。OpenTouryo#830）でハッシュにして保管する。ASVS 5.0.0 6.5.2。#564）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;

using Touryo.Infrastructure.Public.Security.Pwd;

namespace MultiPurposeAuthSite.Password
{
    /// <summary>パスワードでない秘密（2FA の回復コード）のハッシュ（#564）</summary>
    /// <remarks>
    /// **112 ビットに満たない秘密は、ソルト付きの承認されたハッシュで保管する**（ASVS 5.0.0 6.5.2）。
    /// **方式は Open棟梁 の `GetPasswordHashV3`**（PBKDF2-HMAC-SHA512・210,000 回。OWASP Password Storage Cheat Sheet。OpenTouryo#830）。
    /// **保管の形は PHC string format**（`$pbkdf2-sha512$i=210000$ソルト$ハッシュ`。1 件 133 文字）。
    ///
    /// - **利用者（1 回の作成）ごとに 1 つのソルトを、暗号論的な乱数で作り、その組のコードに共通に使う。**
    ///   照合は、ソルトの組ごとに 1 回だけ導出する（`IndexOfSaltedPassword`）ので、10 件と照らしても 1 回で済む
    ///   （開発機で net48 は 1 回 約 1 秒。件ごとに導出すると 10 秒かかる）
    /// - **作るときは、件ごとに導出が要るので、並列にする**（人の判断。順に作ると net48 で 10 秒ほど待たせる）
    /// - 利用者に結び付かないので、`CustomPasswordHasher`（パスワード。#575）とは分けた
    /// </remarks>
    public static class SecretHasher
    {
        /// <summary>ソルトの長さ（バイト。NIST SP 800-132 5.1 の 128 ビット）</summary>
        private const int SaltLength = 16;

        /// <summary>保管の形の接頭辞（`GetPasswordHashV3` の PBKDF2）</summary>
        private const string HashedPrefix = "$pbkdf2-";

        /// <summary>秘密の組（1 回に作った回復コード）を、共通のソルトでハッシュにする</summary>
        /// <param name="secrets">秘密（平文。作ったばかりの回復コード）</param>
        /// <returns>ハッシュ（並びは秘密と同じ）</returns>
        public static string[] HashSecrets(IEnumerable<string> secrets)
        {
            string[] plain = (secrets ?? Enumerable.Empty<string>()).ToArray();
            string[] hashed = new string[plain.Length];

            //  **ソルトは組ごとに作り、使い回さない**（同じソルトの値どうしは、同じ秘密なら同じ文字列になる。OpenTouryo#830）
            byte[] salt = new byte[SecretHasher.SaltLength];

            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
            }

            Parallel.For(0, plain.Length, i =>
            {
                hashed[i] = GetPasswordHashV3.GetSaltedPassword(
                    plain[i], GetPasswordHashV3.DefaultHashAlgorithm, GetPasswordHashV3.DefaultIterations, salt);
            });

            return hashed;
        }

        /// <summary>送られた秘密が、保管したハッシュのどれと一致するか</summary>
        /// <param name="hashedSecrets">保管したハッシュ（`HashSecrets` の形でないものは飛ばす）</param>
        /// <param name="providedSecret">送られた秘密</param>
        /// <returns>一致した位置（0 から）。無ければ -1</returns>
        /// <remarks>
        /// **`HashSecrets` の形（PBKDF2）だけを照合する。** #564 の前に平文で保管した回復コードは、人の判断で照合に使わない（作り直してもらう）。
        /// ハッシュは定数時間で比べる（部品の `FixedTimeComparer`）。
        /// </remarks>
        public static int IndexOfSecret(IEnumerable<string> hashedSecrets, string providedSecret)
        {
            if (string.IsNullOrEmpty(providedSecret) || hashedSecrets == null)
            {
                return -1;
            }

            //  **形の違うものは null にして位置を保つ**（部品は読めない値を飛ばす）
            return GetPasswordHashV3.IndexOfSaltedPassword(providedSecret,
                hashedSecrets.Select(h => SecretHasher.IsHashedSecret(h) ? h : null).ToArray());
        }

        /// <summary>`HashSecrets` の形（`$pbkdf2-` で始まる）か</summary>
        /// <param name="value">値</param>
        /// <returns>`HashSecrets` の形なら true</returns>
        public static bool IsHashedSecret(string value)
        {
            return !string.IsNullOrEmpty(value) && value.StartsWith(SecretHasher.HashedPrefix, StringComparison.Ordinal);
        }
    }
}
