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
//* クラス名        ：SecretProtectorTests
//* クラス日本語名  ：利用者ストアに入る秘密の暗号（enc:v2: と enc:v1:）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/01  玄人 幸道         新規（#646）
//**********************************************************************************

using System;
using System.Collections.Generic;
using MultiPurposeAuthSite.Util.Sts;
using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// 利用者ストアに入る秘密（クライアントの秘密・上流の秘密・上流の署名の鍵のパスワード）は、
    /// **改ざんを確かめる暗号（`enc:v2:`。AES-256-GCM ＋ PBKDF2 の 60 万回）で書き**、古い形（`enc:v1:`。AES-CBC）も読む（#646）。
    /// **暗号文は DB の中にだけ在る**ので、E2E からは見えない（E2E は、暗号化した秘密で認証できることを測る）。
    /// </summary>
    /// <remarks>
    /// **固定の暗号文は、このコードではなく PowerShell で作った**（`enc:v1:` は直す前の作り（.NET の `Aes` の CBC）、
    /// `enc:v2:` は .NET の標準の `AesGcm` と `HKDF`。**Open棟梁 の部品（Bouncy Castle）と、ここの HKDF とは別の実装**）。
    /// `enc:v2:` の固定の値は、AAD（形の印と導き方）も入れて作ったので、**AAD を変えると読めない**（AAD を空にした版で落ちることを確かめた）。
    ///
    /// **古い形（`enc:v1:`）は、改ざんを確かめられない**（MAC が無い）。**書き換えた `enc:v1:` を断ることは測らない** —
    /// CBC の復号はパディングが偶然合えば（およそ 1/256）でたらめな平文を返すので、断ることを期待するテストはまれに落ちる。
    /// **`enc:v1:` の行は、次に保存したときに `enc:v2:` で書き直す**（#646）。
    /// </remarks>
    public class SecretProtectorTests : IDisposable
    {
        /// <summary>鍵（`UserStoreSecretPassword`）</summary>
        private const string Password = "UnitTest_V2_Password";

        /// <summary>設定（鍵あり）</summary>
        public SecretProtectorTests()
        {
            SecretProtectorTests.UsePassword(SecretProtectorTests.Password);
        }

        /// <summary>設定を戻す</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>鍵を設定する</summary>
        /// <param name="password">鍵</param>
        private static void UsePassword(string password)
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "UserStoreSecretPassword", password }
            });
        }

        /// <summary>暗号文の中の導き方（1 バイト目）</summary>
        /// <param name="stored">保管の値</param>
        /// <returns>導き方</returns>
        private static byte DerivationOf(string stored)
        {
            return Convert.FromBase64String(stored.Substring("enc:v2:".Length))[0];
        }

        /// <summary>base64 の中の 1 バイトを置き換えた値</summary>
        /// <param name="stored">保管の値</param>
        /// <param name="index">位置</param>
        /// <param name="value">値</param>
        /// <returns>書き換えた値</returns>
        private static string SetByte(string stored, int index, byte value)
        {
            byte[] all = Convert.FromBase64String(stored.Substring("enc:v2:".Length));

            all[index] = value;

            return "enc:v2:" + Convert.ToBase64String(all);
        }

        /// <summary>base64 の中の 1 バイトの 1 ビットを反転した値</summary>
        /// <param name="stored">保管の値</param>
        /// <param name="prefix">形の印</param>
        /// <param name="index">反転するバイトの位置（負なら末尾から）</param>
        /// <returns>書き換えた値</returns>
        private static string FlipBit(string stored, string prefix, int index)
        {
            byte[] all = Convert.FromBase64String(stored.Substring(prefix.Length));
            int i = index < 0 ? all.Length + index : index;

            all[i] ^= 0x01;

            return prefix + Convert.ToBase64String(all);
        }

        [Fact]
        [Basis("OWASP ASVS 5.0.0 11.3.2 / 設計：SecretProtector の remarks / #646")]
        public void Protect_WritesV2_AndRoundTrips()
        {
            string stored = SecretProtector.Protect("client-secret-日本語");

            Assert.StartsWith("enc:v2:", stored);
            Assert.Equal("client-secret-日本語", SecretProtector.Unprotect(stored));

            //  **既定の導き方は、プロセスで 1 回（0x02）。**
            Assert.Equal(0x02, SecretProtectorTests.DerivationOf(stored));

            //  **salt と nonce は 1 件ごと**なので、同じ秘密でも暗号文は違う。
            Assert.NotEqual(stored, SecretProtector.Protect("client-secret-日本語"));
        }

        [Fact]
        [Basis("設計：SecretProtector の remarks（導き方は呼び出し側が選び、読むときは暗号文の中の印に従う） / #646")]
        public void Protect_WritesPerSecret_WhenTheCallerChoosesIt()
        {
            string stored = SecretProtector.Protect("client-secret", SecretKeyDerivation.PerSecret);

            Assert.Equal(0x01, SecretProtectorTests.DerivationOf(stored));

            //  **読む口は 1 つ**（導き方を問わない）。
            Assert.Equal("client-secret", SecretProtector.Unprotect(stored));
            Assert.Equal(0x02, SecretProtectorTests.DerivationOf(
                SecretProtector.Protect("client-secret", SecretKeyDerivation.PerProcess)));
        }

        [Theory]
        [InlineData("enc:v2:ARUWFxgZGhscHR4fICEiIyTJysvMzc7P0NHS09Qk+wJDMq+bkvkCW2fPic53rBN+mmOp6rNAeRGePAvegZqrjw==")] // PerSecret
        [InlineData("enc:v2:AhUWFxgZGhscHR4fICEiIyTJysvMzc7P0NHS09T0fuXe4vVF9MtuMxKVSVxHBU6qIV1myIEQLwLbjPmlchImlg==")] // PerProcess
        [Basis("別実装：.NET の AesGcm・HKDF で作った enc:v2: を復号できる / NIST SP 800-38D / RFC 5869 / #646")]
        public void Unprotect_ReadsV2_MadeByAnotherImplementation(string stored)
        {
            Assert.Equal("secret-v2-日本語", SecretProtector.Unprotect(stored));
        }

        [Theory]
        [InlineData(0)]   // 導き方（0x02 → 0x03。知らない導き方）
        [InlineData(1)]   // salt
        [InlineData(17)]  // nonce
        [InlineData(29)]  // 暗号文
        [InlineData(-1)]  // タグ
        [Basis("OWASP ASVS 5.0.0 11.3.3 / #646")]
        public void Unprotect_RefusesV2_WhenAnyBitIsChanged(int index)
        {
            string stored = SecretProtector.Protect("client-secret");

            //  **1 ビットでも変えたら、平文として使わせない**（空を返す）。
            Assert.Equal("", SecretProtector.Unprotect(SecretProtectorTests.FlipBit(stored, "enc:v2:", index)));
        }

        [Theory]
        [InlineData(SecretKeyDerivation.PerSecret, 0x02)]
        [InlineData(SecretKeyDerivation.PerProcess, 0x01)]
        [Basis("OWASP ASVS 5.0.0 11.3.3 / #646")]
        public void Unprotect_RefusesV2_WhenTheDerivationIsSwapped(SecretKeyDerivation derivation, byte swapped)
        {
            //  **導き方の印も AAD に入れてある**ので、もう一つの導き方に書き換えても、平文は出ない。
            string stored = SecretProtector.Protect("client-secret", derivation);

            Assert.Equal("", SecretProtector.Unprotect(SecretProtectorTests.SetByte(stored, 0, swapped)));
        }

        [Fact]
        [Basis("#297 / #646（既存の行を読めること）")]
        public void Unprotect_ReadsV1_MadeBeforeTheChange()
        {
            SecretProtectorTests.UsePassword("UnitTest_V1_Password");

            Assert.Equal("secret-v1-日本語", SecretProtector.Unprotect(
                "enc:v1:AQIDBAUGBwgJCgsMDQ4PEGVmZ2hpamtsbW5vcHFyc3Rm7d51+MMUHQBDHNT8XA6R8Yk4SNVKmCGpzQxQW/YVcg=="));
        }

        [Fact]
        [Basis("設計：SecretProtector.Protect の remarks（二重に暗号化しない） / #646")]
        public void Protect_DoesNotReencrypt_AnExistingValue()
        {
            const string v1 = "enc:v1:AQIDBAUGBwgJCgsMDQ4PEGVmZ2hpamtsbW5vcHFyc3Rm7d51+MMUHQBDHNT8XA6R8Yk4SNVKmCGpzQxQW/YVcg==";

            Assert.Equal(v1, SecretProtector.Protect(v1));

            string v2 = SecretProtector.Protect("client-secret");

            Assert.Equal(v2, SecretProtector.Protect(v2));
        }

        [Fact]
        [Basis("設計：SecretProtector.Unprotect の remarks（鍵を取り違えた値を、平文として使わせない） / #646")]
        public void Unprotect_RefusesV2_WithAnotherPassword()
        {
            string stored = SecretProtector.Protect("client-secret");

            SecretProtectorTests.UsePassword("Another_Password");

            Assert.Equal("", SecretProtector.Unprotect(stored));
        }

        [Fact]
        [Basis("リポジトリの前提：ClientSecret・SigningPfxPassword の列は 512 文字（Create_UserStore.sql）、画面の入力は 256 文字まで（IdFederationUpstreamViewModel） / #646")]
        public void Protect_FitsTheColumn_ForALongSecret()
        {
            //  **画面で入れられる長さの秘密は、`enc:v2:` でも列に入る。**
            //    列に入る平文の上限は、`enc:v2:` が 333 バイト、`enc:v1:` が 335 バイト（GCM はパディングが無く、導き方・nonce・タグの分だけ長い）。
            string stored = SecretProtector.Protect(new string('a', 256));

            Assert.True(stored.Length <= 512, "長さ：" + stored.Length);
        }
    }
}
