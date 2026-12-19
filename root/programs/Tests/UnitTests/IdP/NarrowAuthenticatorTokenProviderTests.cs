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
//* クラス名        ：NarrowAuthenticatorTokenProviderTests
//* クラス日本語名  ：認証アプリのコードを前後 1 刻みだけで受けるプロバイダ（NarrowAuthenticatorTokenProvider）の単体テスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規作成（#585）
//**********************************************************************************

using System.Text;

using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// 認証アプリのコード（RFC 6238）の計算と、受ける刻みの幅（OWASP ASVS 5.0.0 6.5.5。#585）。E2E は `RT-585.1`。
    /// </summary>
    public class NarrowAuthenticatorTokenProviderTests
    {
        /// <summary>RFC 6238 の付録 B の SHA-1 の値（8 桁の下 6 桁）と一致する</summary>
        [Theory]
        [Basis("RFC 6238 Appendix B（SHA-1 の試験値）")]
        [InlineData(59L, 287082)]
        [InlineData(1111111109L, 81804)]
        [InlineData(1111111111L, 50471)]
        [InlineData(1234567890L, 5924)]
        [InlineData(2000000000L, 279037)]
        public void RFC6238の試験値と一致する(long unixSeconds, int expected)
        {
            byte[] key = Encoding.ASCII.GetBytes("12345678901234567890");

            Assert.Equal(expected, NarrowAuthenticatorTokenProvider.Compute(key, unixSeconds / 30));
        }

        /// <summary>今の刻みと前後 1 刻みのコードだけを受ける</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 6.5.5 / RFC 6238 §5.2 / #585")]
        public void 前後1刻みのコードだけを受ける()
        {
            byte[] key = Encoding.ASCII.GetBytes("12345678901234567890");
            long step = 1000000;

            for (long d = -1; d <= 1; d++)
            {
                Assert.True(NarrowAuthenticatorTokenProvider.Matches(
                    key, step, NarrowAuthenticatorTokenProvider.Compute(key, step + d), NarrowAuthenticatorTokenProvider.AllowedSteps));
            }

            foreach (long d in new long[] { -3, -2, 2, 3 })
            {
                int code = NarrowAuthenticatorTokenProvider.Compute(key, step + d);
                bool sameAsNear = false;

                for (long n = -1; n <= 1; n++)
                {
                    sameAsNear |= (NarrowAuthenticatorTokenProvider.Compute(key, step + n) == code);
                }

                // 近い刻みのコードとたまたま同じなら、確かめられない（試験の鍵と刻みでは起きない）。
                Assert.False(sameAsNear);
                Assert.False(NarrowAuthenticatorTokenProvider.Matches(key, step, code, NarrowAuthenticatorTokenProvider.AllowedSteps));
            }

            Assert.Equal(1, NarrowAuthenticatorTokenProvider.AllowedSteps);
        }

        /// <summary>Base32 を復号し、Base32 でない文字を含めば null</summary>
        [Fact]
        [Basis("RFC 4648 §10（Base32 の試験値）")]
        public void Base32を復号する()
        {
            Assert.Equal("foobar", Encoding.ASCII.GetString(NarrowAuthenticatorTokenProvider.FromBase32("MZXW6YTBOI======")));
            Assert.Equal("foobar", Encoding.ASCII.GetString(NarrowAuthenticatorTokenProvider.FromBase32("mzxw6ytboi")));
            Assert.Null(NarrowAuthenticatorTokenProvider.FromBase32("MZXW6YTB0I"));
        }
    }
}
