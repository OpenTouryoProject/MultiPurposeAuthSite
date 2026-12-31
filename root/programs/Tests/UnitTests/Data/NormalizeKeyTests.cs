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
//* クラス名        ：NormalizeKeyTests
//* クラス日本語名  ：利用者名・メアドの、引くための形のテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/01  玄人 幸道         新規作成（#645）
//**********************************************************************************

using System.Globalization;
using System.Threading;

using Microsoft.AspNetCore.Identity;

using MultiPurposeAuthSite;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Data
{
    /// <summary>ApplicationUser.NormalizeKey（net48 版が、正規化した列の値と、引くときの値を作る）</summary>
    /// <remarks>
    /// **net48 版と net10.0 版は、同じ DB を使える**ので、**net48 版が作る値は、net10.0 版（ASP.NET Core Identity の既定）が作る値と同じでなければならない**（#645）。
    /// </remarks>
    public class NormalizeKeyTests
    {
        /// <summary>ASP.NET Core Identity の既定の正規化と同じ値になる（文化に依らない）</summary>
        /// <param name="value">利用者名かメアド</param>
        [Theory]
        [Basis("別実装：ASP.NET Core Identity の UpperInvariantLookupNormalizer と一致 / #645")]
        [InlineData("e2e_rt645_user")]
        [InlineData("Alice@Example.COM")]
        [InlineData("istanbul@example.com")]
        [InlineData("cafe\u0301@example.com")]
        public void Identityの既定の正規化と同じ値になる(string value)
        {
            UpperInvariantLookupNormalizer identity = new UpperInvariantLookupNormalizer();

            CultureInfo saved = Thread.CurrentThread.CurrentCulture;

            try
            {
                //  **トルコ語の文化では、文化に依る大文字（`ToUpper()`）は `i` を `İ` にする**（以前の net48 版の書き方）
                Thread.CurrentThread.CurrentCulture = new CultureInfo("tr-TR");

                Assert.Equal(identity.NormalizeEmail(value), ApplicationUser.NormalizeKey(value));
                Assert.Equal(identity.NormalizeName(value), ApplicationUser.NormalizeKey(value));
            }
            finally
            {
                Thread.CurrentThread.CurrentCulture = saved;
            }
        }

        /// <summary>大文字小文字だけ違う値は、同じ値になる</summary>
        [Fact]
        [Basis("設計：ApplicationUser.NormalizeKey の remarks / #645")]
        public void 大文字小文字だけ違う値は同じ値になる()
        {
            Assert.Equal(ApplicationUser.NormalizeKey("alice@example.com"), ApplicationUser.NormalizeKey("ALICE@Example.Com"));
        }
    }
}
