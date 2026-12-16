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
//* クラス名        ：RandomToken
//* クラス日本語名  ：推測できない参照の値（request_uri・refresh_token・device_code）を作る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規（160 ビットの暗号論的な乱数を base32 の 32 文字で表す。RFC 6749 §10.10。#541）
//**********************************************************************************

using System.Security.Cryptography;
using System.Text;

namespace MultiPurposeAuthSite.Util.Sts
{
    /// <summary>
    /// 推測できない参照の値（`request_uri`・`refresh_token`・`device_code`）を作る（#541）。
    /// </summary>
    /// <remarks>
    /// **160 ビットの暗号論的な乱数を、小文字の base32（RFC 4648 §6 の字母を小文字にしたもの）の 32 文字で表す。**
    ///
    /// | 決めたこと | 理由 |
    /// |---|---|
    /// | **160 ビット** | RFC 6749 §10.10 は、推測できる確率を 2^-128 以下にすることを MUST、2^-160 以下を SHOULD とする。**以前は `Guid.NewGuid()` 1 つ分で 122 ビット**（版と種類の 6 ビットが固定）だった |
    /// | **`RandomNumberGenerator`** | `Guid.NewGuid()` が暗号用の乱数から作られることは、API の約束ではない |
    /// | **base32（小文字）** | **大文字と小文字を区別しない。** SQL Server の DDL は照合順序を指定しておらず、既定の照合は大文字小文字を区別しないので、base64url では引く側で値が重なり、実効の強さが下がる |
    /// | **32 文字** | 以前の値（32 桁の 16 進）と同じ長さ。**保管の列（`RequestObject.Urn`・`DeviceAuthZData.DeviceCode`）の 38 文字に収まる**ので、DDL を変えない |
    ///
    /// **字母に `:` を含まない**ので、`RequestObject` に同居する CIBA の `jti` のキー（接頭辞付き。#243）と重ならない。
    /// </remarks>
    public static class RandomToken
    {
        /// <summary>乱数のバイト数（160 ビット）</summary>
        public const int Bytes = 20;

        /// <summary>作る値の文字数（160 ÷ 5）</summary>
        public const int Length = 32;

        /// <summary>小文字の base32 の字母（RFC 4648 §6 を小文字にしたもの）</summary>
        public const string Alphabet = "abcdefghijklmnopqrstuvwxyz234567";

        /// <summary>新しい値を作る</summary>
        /// <returns>32 文字の小文字の base32</returns>
        public static string Create()
        {
            byte[] bytes = new byte[RandomToken.Bytes];

            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }

            return RandomToken.ToBase32(bytes);
        }

        /// <summary>バイト列を、小文字の base32（パディング無し）にする</summary>
        /// <param name="bytes">バイト列</param>
        /// <returns>小文字の base32</returns>
        public static string ToBase32(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder((bytes.Length * 8 + 4) / 5);

            int buffer = 0;
            int bits = 0;

            foreach (byte b in bytes)
            {
                buffer = (buffer << 8) | b;
                bits += 8;

                while (bits >= 5)
                {
                    sb.Append(RandomToken.Alphabet[(buffer >> (bits - 5)) & 0x1F]);
                    bits -= 5;
                }

                // 使い終えた上位のビットを捨てる（シフトで int の外へ溢れさせない）。
                buffer &= (1 << bits) - 1;
            }

            if (bits > 0)
            {
                sb.Append(RandomToken.Alphabet[(buffer << (5 - bits)) & 0x1F]);
            }

            return sb.ToString();
        }
    }
}
