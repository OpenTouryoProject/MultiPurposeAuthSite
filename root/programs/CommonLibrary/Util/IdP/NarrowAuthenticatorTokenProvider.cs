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
//* クラス名        ：NarrowAuthenticatorTokenProvider
//* クラス日本語名  ：認証アプリ（TOTP）のコードを、前後 1 刻みだけで受ける 2FA のプロバイダ（net10.0 版。ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#585）
//*  2026/12/29  玄人 幸道         .NET のコード分析のセキュリティの規則の警告を、理由を書いて抑えた（#602）
//**********************************************************************************

#if !NETFX
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Identity;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// **認証アプリ（TOTP。RFC 6238。SHA-1・30 秒・6 桁）のコードを、今の刻みと前後 1 刻みだけで受ける**（#585）。
    /// </summary>
    /// <remarks>
    /// **OWASP ASVS 5.0.0 6.5.5** は TOTP の寿命を 30 秒以内とする。
    /// **部品（ASP.NET Core Identity の `AuthenticatorTokenProvider`）は前後 2 刻みを受け、コードが通るのは最長でおよそ 150 秒だった**（#569 で部品のソースから確かめた）。
    ///
    /// - **前後 1 刻みにした**（人の判断。#585）。**後ろへ 1 刻みは、RFC 6238 §5.2 が送る間の遅れのために勧めるもの**。**前へ 1 刻みは、端末の時計のずれのための別の判断**（§5.2 の推奨の外）。
    ///   コードが通るのは最長でおよそ 90 秒で、**6.5.5 の 30 秒を字のとおりには満たさない**（`13_CONFIGURATION.md`）
    /// - **鍵とコードの扱いは、部品と同じ**（鍵は利用者の Base32 の共有鍵。コードは `int.TryParse` で数にして比べる）。
    ///   **使い切りは、利用者の管理の部品が記録する**（`TwoFactorCodeLedger`）
    /// - **net48 版には、認証アプリの 2FA が無い**
    /// </remarks>
    public class NarrowAuthenticatorTokenProvider : AuthenticatorTokenProvider<ApplicationUser>
    {
        /// <summary>今の刻みの前後に受ける刻みの数</summary>
        public const int AllowedSteps = 1;

        /// <summary>刻みの秒（RFC 6238 の既定。認証アプリが使う値）</summary>
        public const int StepSeconds = 30;

        /// <summary>コードを確かめる</summary>
        /// <param name="purpose">purpose</param>
        /// <param name="token">コード</param>
        /// <param name="manager">UserManager</param>
        /// <param name="user">ApplicationUser</param>
        /// <returns>今の刻みと前後 1 刻みのどれかのコードなら true</returns>
        public override async Task<bool> ValidateAsync(
            string purpose, string token, UserManager<ApplicationUser> manager, ApplicationUser user)
        {
            string key = await manager.GetAuthenticatorKeyAsync(user);

            if (string.IsNullOrEmpty(key) || !int.TryParse(token, out int code))
            {
                return false;
            }

            byte[] keyBytes = NarrowAuthenticatorTokenProvider.FromBase32(key);

            if (keyBytes == null || keyBytes.Length == 0)
            {
                return false;
            }

            return NarrowAuthenticatorTokenProvider.Matches(
                keyBytes, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / NarrowAuthenticatorTokenProvider.StepSeconds,
                code, NarrowAuthenticatorTokenProvider.AllowedSteps);
        }

        /// <summary>コードが、刻みの前後 window 刻みのどれかのコードか</summary>
        /// <param name="key">共有鍵</param>
        /// <param name="step">今の刻み（UNIX 時間の秒 / 30）</param>
        /// <param name="code">コード</param>
        /// <param name="window">前後に受ける刻みの数</param>
        /// <returns>合えば true</returns>
        public static bool Matches(byte[] key, long step, int code, int window)
        {
            bool matched = false;

            //  **合っても途中で抜けない**（どの刻みで合ったかを、時間で読ませない）。
            for (long i = -window; i <= window; i++)
            {
                matched |= (NarrowAuthenticatorTokenProvider.Compute(key, step + i) == code);
            }

            return matched;
        }

        /// <summary>刻みのコードを計算する（RFC 6238。HMAC-SHA-1・6 桁）</summary>
        /// <param name="key">共有鍵</param>
        /// <param name="step">刻み</param>
        /// <returns>コード（0〜999999）</returns>
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "TOTP の HMAC-SHA1 は RFC 6238 §1.2・RFC 4226 §5.2 の定め（認証アプリが計算する）。#602")]
        public static int Compute(byte[] key, long step)
        {
            byte[] counter = BitConverter.GetBytes(step);

            if (BitConverter.IsLittleEndian)
            {
                Array.Reverse(counter);
            }

            byte[] hash;

            using (HMACSHA1 hmac = new HMACSHA1(key))
            {
                hash = hmac.ComputeHash(counter);
            }

            // RFC 4226 §5.3 の Dynamic Truncation
            int offset = hash[hash.Length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                | (hash[offset + 1] << 16)
                | (hash[offset + 2] << 8)
                | hash[offset + 3];

            return binary % 1000000;
        }

        /// <summary>Base32（RFC 4648 §6）を復号する</summary>
        /// <param name="input">Base32</param>
        /// <returns>バイト列。Base32 でない文字を含めば null</returns>
        public static byte[] FromBase32(string input)
        {
            const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

            List<byte> output = new List<byte>();
            int buffer = 0;
            int bits = 0;

            foreach (char c in input.TrimEnd('=').ToUpperInvariant())
            {
                int v = Alphabet.IndexOf(c);

                if (v < 0)
                {
                    return null;
                }

                buffer = ((buffer << 5) | v) & 0xFFFF;
                bits += 5;

                if (8 <= bits)
                {
                    output.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                    bits -= 8;
                }
            }

            return output.ToArray();
        }
    }
}
#endif
