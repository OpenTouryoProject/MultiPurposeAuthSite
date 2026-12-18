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
//*  2026/12/18  玄人 幸道         回数を配備で決める（本番 210,000 回・IsDebug は 1,000 回）。パスワードの置き換えの判定（IsCurrent）を足した（#575）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Co;

using Touryo.Infrastructure.Public.Security.Pwd;

namespace MultiPurposeAuthSite.Password
{
    /// <summary>パスワードでない秘密（2FA の回復コード）のハッシュ（#564）</summary>
    /// <remarks>
    /// **112 ビットに満たない秘密は、ソルト付きの承認されたハッシュで保管する**（ASVS 5.0.0 6.5.2）。
    /// **方式は Open棟梁 の `GetPasswordHashV3`**（PBKDF2-HMAC-SHA512・210,000 回。OWASP Password Storage Cheat Sheet。OpenTouryo#830）。
    /// **保管の形は PHC string format**（`$pbkdf2-sha512$i=210000$ソルト$ハッシュ`。1 件 133 文字）。
    /// **回数は `Iterations`**（本番 210,000 回・`IsDebug` の配備は 1,000 回。#575）。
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

        /// <summary>今の方式（PBKDF2-HMAC-SHA512）の、回数の前までの接頭辞</summary>
        private const string CurrentAlgorithmPrefix = "$pbkdf2-sha512$i=";

        /// <summary>新しく作るハッシュの回数（パスワード・回復コード。#575）</summary>
        /// <remarks>
        /// **本番は 210,000 回に固定**（`GetPasswordHashV3.DefaultIterations`。設定で変えない。人の判断）。
        /// **`IsDebug` の配備（mem のストアを含む）だけ、部品の下限の 1,000 回**（`GetPasswordHashV3.MinIterations`。NIST SP 800-132 5.2）。
        /// 210,000 回では、E2E の通しが約 2.7 倍（568 秒 → 約 1,530 秒）になったため（人の判断。#575）。
        /// **デバッグで作った DB は本番に持ち越さない。** 持ち越しても、パスワードは次のサインインで本番の回数に置き換わる（`IsCurrent`）が、それまでと回復コードは弱いまま。
        /// </remarks>
        public static int Iterations
        {
            get
            {
                return Config.IsDebug ? GetPasswordHashV3.MinIterations : GetPasswordHashV3.DefaultIterations;
            }
        }

        /// <summary>保管したハッシュが、今の方式で、今の回数以上か（置き換えが要らないか）</summary>
        /// <param name="hashed">保管したハッシュ（照合に通ったもの）</param>
        /// <returns>置き換えが要らなければ true</returns>
        /// <remarks>
        /// **回数が今より多いものは置き換えない**（本番の DB をデバッグの配備で開いても、回数を下げない。#575）。
        /// </remarks>
        public static bool IsCurrent(string hashed)
        {
            if (string.IsNullOrEmpty(hashed) || !hashed.StartsWith(SecretHasher.CurrentAlgorithmPrefix, StringComparison.Ordinal))
            {
                return false;
            }

            int start = SecretHasher.CurrentAlgorithmPrefix.Length;
            int end = hashed.IndexOf('$', start);

            return 0 < end
                && int.TryParse(hashed.Substring(start, end - start), NumberStyles.None, CultureInfo.InvariantCulture, out int iterations)
                && SecretHasher.Iterations <= iterations;
        }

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

            //  **回数は配備で決まる**（本番 210,000 回・IsDebug は 1,000 回。#575）
            int iterations = SecretHasher.Iterations;

            Parallel.For(0, plain.Length, i =>
            {
                hashed[i] = GetPasswordHashV3.GetSaltedPassword(
                    plain[i], GetPasswordHashV3.DefaultHashAlgorithm, iterations, salt);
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
