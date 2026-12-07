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
//* クラス名        ：KeyLengthTests
//* クラス日本語名  ：クライアントの RSA の鍵の長さの判定（Open棟梁 の JwsFactory.HasAcceptableKeyLength）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/06  玄人 幸道         新規作成（#477）
//*  2026/12/07  玄人 幸道         判定を Open棟梁 の JwsFactory.HasAcceptableKeyLength に寄せたので、それを測る形にした。ビット長の境目は RSAParameters の版で測る（#491）
//**********************************************************************************

using System;
using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Public.Security.Jwt;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `JwsFactory.HasAcceptableKeyLength`（Open棟梁。MPAS は `CmnEndpoints.VerifyingJwsOf` から呼ぶ。#491）
    /// </summary>
    /// <remarks>
    /// **MPAS が頼る部品の約束を、MPAS の側でも測る**（DLL を入れ替えると、部品の振る舞いが変わりうる。OpenTouryo#757）。
    /// E2E は、動的登録した 1024・2048 ビットの鍵で、クライアント認証と Request Object を測る（`RT-477.1`・`.2`）。ここでは、境目と読めない値を測る。
    /// </remarks>
    public class KeyLengthTests
    {
        /// <summary>RSA の公開鍵の JWK を作る</summary>
        /// <param name="bits">鍵の長さ</param>
        /// <returns>JWK</returns>
        private static JObject RsaJwk(int bits)
        {
            using (RSA rsa = RSA.Create(bits))
            {
                RSAParameters p = rsa.ExportParameters(false);

                return new JObject()
                {
                    { "kty", "RSA" },
                    { "n", KeyLengthTests.Base64Url(p.Modulus) },
                    { "e", KeyLengthTests.Base64Url(p.Exponent) }
                };
            }
        }

        /// <summary>Base64url（パディング無し）</summary>
        private static string Base64Url(byte[] value)
        {
            return Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        /// <summary>2048 ビット以上の RSA の鍵は使ってよく、それより短い鍵は使わない</summary>
        [Fact]
        [Basis("RFC 7518 §3.3 / RFC 7518 §3.5 / FAPI 2.0 Security Profile §5.4.1 / #477 / #491")]
        public void RSAの鍵は2048ビット以上だけを使う()
        {
            Assert.False(JwsFactory.HasAcceptableKeyLength(KeyLengthTests.RsaJwk(1024)));
            Assert.True(JwsFactory.HasAcceptableKeyLength(KeyLengthTests.RsaJwk(2048)));
            Assert.True(JwsFactory.HasAcceptableKeyLength(KeyLengthTests.RsaJwk(3072)));
        }

        /// <summary>法の先頭に 0 のバイトを付けても、長さは変わらない（符号の 0 を数えない）</summary>
        [Fact]
        [Basis("RFC 7518 §2（Base64urlUInt）/ RFC 7518 §6.3.1.1 / #477 / #491")]
        public void 法の先頭の0のバイトは数えない()
        {
            JObject jwk = KeyLengthTests.RsaJwk(1024);
            byte[] modulus = Convert.FromBase64String(
                KeyLengthTests.Pad(((string)jwk["n"]).Replace('-', '+').Replace('_', '/')));

            //  **先頭に 0 を 128 バイト付ける**（バイト数だけで数えると 2048 ビット相当になる）。
            byte[] padded = new byte[modulus.Length + 128];
            Buffer.BlockCopy(modulus, 0, padded, 128, modulus.Length);
            jwk["n"] = KeyLengthTests.Base64Url(padded);

            Assert.False(JwsFactory.HasAcceptableKeyLength(jwk));
        }

        /// <summary>ビット長の境目（2047・2048 ビット。先頭の 0 のバイトは数えない）</summary>
        /// <remarks>
        /// **数え方そのもの（Open棟梁 の `GetBitLength`）は公開されていない**ので、法を受ける版（`RSAParameters`）で境目を測る
        /// （JWK を受ける版と同じ数え方。Open棟梁 の XML コメント）。
        /// </remarks>
        [Fact]
        [Basis("RFC 7518 §3.3 / 設計：Open棟梁 の JwsFactory.HasAcceptableKeyLength(RSAParameters) の XML コメント（JWK を受ける版と同じ数え方。先頭の 0 のバイトは数えない） / #491")]
        public void ビット長の境目()
        {
            byte[] bits2048 = new byte[256];
            bits2048[0] = 0x80;
            Assert.True(JwsFactory.HasAcceptableKeyLength(new RSAParameters() { Modulus = bits2048 }));

            byte[] bits2047 = new byte[256];
            bits2047[0] = 0x7F;
            Assert.False(JwsFactory.HasAcceptableKeyLength(new RSAParameters() { Modulus = bits2047 }));

            //  **先頭の 0 のバイトは数えない**（257 バイトでも、値は 2047 ビット）。
            byte[] padded2047 = new byte[257];
            padded2047[1] = 0x7F;
            Assert.False(JwsFactory.HasAcceptableKeyLength(new RSAParameters() { Modulus = padded2047 }));

            Assert.False(JwsFactory.HasAcceptableKeyLength(new RSAParameters() { Modulus = new byte[256] }));
            Assert.False(JwsFactory.HasAcceptableKeyLength(new RSAParameters()));
        }

        /// <summary>`n` が無い・文字列でない・Base64url でない RSA の鍵は使わない（例外にしない）</summary>
        [Fact]
        [Basis("設計：Open棟梁 の JwsFactory.HasAcceptableKeyLength の XML コメント（RSA で n が読めなければ false。例外にしない） / #491")]
        public void nが読めないRSAの鍵は使わない()
        {
            Assert.False(JwsFactory.HasAcceptableKeyLength(new JObject() { { "kty", "RSA" } }));
            Assert.False(JwsFactory.HasAcceptableKeyLength(new JObject() { { "kty", "RSA" }, { "n", 12345 } }));
            Assert.False(JwsFactory.HasAcceptableKeyLength(new JObject() { { "kty", "RSA" }, { "n", "A" } }));
            Assert.False(JwsFactory.HasAcceptableKeyLength(new JObject() { { "kty", "RSA" }, { "n", "!!!!" } }));
        }

        /// <summary>RSA でない鍵（EC）は、長さで断らない（曲線で決まる）</summary>
        [Fact]
        [Basis("設計：Open棟梁 の JwsFactory.HasAcceptableKeyLength の XML コメント（RSA 以外の鍵は true。EC は曲線が長さを決める） / #491")]
        public void RSAでない鍵は長さで断らない()
        {
            Assert.True(JwsFactory.HasAcceptableKeyLength(new JObject() { { "kty", "EC" }, { "crv", "P-256" } }));

            //  **`kty` が文字列でなくても、例外にしない**（種類の判定 `IsSameKeyType` が先に断る）。
            Assert.True(JwsFactory.HasAcceptableKeyLength(new JObject() { { "kty", new JArray("RSA") } }));
            Assert.True(JwsFactory.HasAcceptableKeyLength(new JObject() { { "kty", new JObject() } }));
        }

        /// <summary>Base64 のパディングを付ける</summary>
        private static string Pad(string s)
        {
            return s + new string('=', (4 - s.Length % 4) % 4);
        }
    }
}
