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
//* クラス名        ：AssertionLifetimeTests
//* クラス日本語名  ：client_assertion・JWT Bearer の assertion の寿命の上限のテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/30  玄人 幸道         新規作成（#626）
//**********************************************************************************

using MultiPurposeAuthSite.TokenProviders;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `client_assertion`・JWT Bearer の `assertion` の寿命の上限（`CmnEndpoints.IsWithinAssertionLifetime`。60 分＋時計のずれ 10 秒。#626）
    /// </summary>
    public class AssertionLifetimeTests
    {
        /// <summary>今（UNIX 時間の秒）</summary>
        private const long Now = 1800000000;

        /// <summary>exp が今から 60 分＋10 秒までなら受け、それより先は断る</summary>
        /// <param name="secondsFromNow">exp − 今（秒）</param>
        /// <param name="expected">受けるか</param>
        [Theory]
        [InlineData(30, true)]
        [InlineData(300, true)]
        [InlineData(3600, true)]
        [InlineData(3610, true)]
        [InlineData(3611, false)]
        [InlineData(7200, false)]
        [InlineData(315360000, false)]
        [Basis("RFC 7523 §3 / #626")]
        public void 寿命が60分を超えるassertionは断る(long secondsFromNow, bool expected)
        {
            Assert.Equal(expected, CmnEndpoints.IsWithinAssertionLifetime(
                AssertionLifetimeTests.Now + secondsFromNow, AssertionLifetimeTests.Now));
        }

        /// <summary>小数の exp（NumericDate は小数を許す）も、上限で比べる</summary>
        [Fact]
        [Basis("RFC 7519 §2 / #626")]
        public void 小数のexpも上限で比べる()
        {
            Assert.True(CmnEndpoints.IsWithinAssertionLifetime(AssertionLifetimeTests.Now + 3610.0m, AssertionLifetimeTests.Now));
            Assert.False(CmnEndpoints.IsWithinAssertionLifetime(AssertionLifetimeTests.Now + 3610.5m, AssertionLifetimeTests.Now));
        }
    }
}
