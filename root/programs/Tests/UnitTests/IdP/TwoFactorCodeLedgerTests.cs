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
//* クラス名        ：TwoFactorCodeLedgerTests
//* クラス日本語名  ：使った 2FA のコードの記録（TwoFactorCodeLedger・UsedOnceProvider.CreateId）の単体テスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規作成（#585）
//**********************************************************************************

using System;
using System.Collections.Generic;

using MultiPurposeAuthSite.Util.IdP;
using MultiPurposeAuthSite.Util.Sts;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// 使った 2FA のコードの記録（OWASP ASVS 5.0.0 6.5.1。#585）。
    /// E2E（`RT-569.6`・`.7`）は、使ったコードの 2 回目を断ることを測る。ここでは、**記録の鍵の作り方**を測る。
    /// </summary>
    public class TwoFactorCodeLedgerTests
    {
        /// <summary>部品が同じ数として受ける形は、同じ鍵になる</summary>
        [Theory]
        [Basis("設計：TwoFactorCodeLedger.Normalize の XML コメント（部品はコードを数として比べる） / #585")]
        [InlineData("012345", "12345")]
        [InlineData("0012345", "12345")]
        [InlineData(" 12345", "12345")]
        [InlineData("12 345", "12345")]
        [InlineData("123-456", "123456")]
        [InlineData("+123456", "123456")]
        [InlineData("123456", "123456")]
        public void 部品が同じ数として受ける形は同じ鍵になる(string code, string expected)
        {
            Assert.Equal(expected, TwoFactorCodeLedger.Normalize(code));
        }

        /// <summary>数にならないコードは、そのまま（部品の確かめに通らない）</summary>
        [Theory]
        [Basis("設計：TwoFactorCodeLedger.Normalize の XML コメント / #585")]
        [InlineData("abc")]
        [InlineData("99999999999")]
        [InlineData("")]
        [InlineData(null)]
        public void 数にならないコードはそのまま(string code)
        {
            Assert.Equal(code, TwoFactorCodeLedger.Normalize(code));
        }

        /// <summary>指紋は部品の組ごとに分かれ、区切りの文字を含む値でも別の組と同じにならない。空の部品があれば作らない</summary>
        [Fact]
        [Basis("設計：UsedOnceProvider.CreateId の XML コメント / #585")]
        public void 指紋は部品の組ごとに分かれる()
        {
            string id = UsedOnceProvider.CreateId("user-a", "Email", "123456");

            Assert.Equal(43, id.Length);
            Assert.Equal(id, UsedOnceProvider.CreateId("user-a", "Email", "123456"));

            //  **利用者・手段が違えば別**（ほかの利用者の記録で塞がれない）。
            Assert.NotEqual(id, UsedOnceProvider.CreateId("user-b", "Email", "123456"));
            Assert.NotEqual(id, UsedOnceProvider.CreateId("user-a", "Phone", "123456"));

            //  **区切りをずらしても、同じにならない**。
            Assert.NotEqual(UsedOnceProvider.CreateId("a\nb", "c"), UsedOnceProvider.CreateId("a", "b\nc"));

            Assert.Equal("", UsedOnceProvider.CreateId("user-a", null, "123456"));
            Assert.Equal("", UsedOnceProvider.CreateId("user-a", "", "123456"));
            Assert.Equal("", UsedOnceProvider.CreateId());
        }

        /// <summary>記録は、コードが通らなくなるまで持つ（認証アプリは短く、ほかは 3 分の刻みの前後 2 刻みより長く）</summary>
        [Fact]
        [Basis("設計：TwoFactorCodeLedger.CodeKeep・AuthenticatorKeep の XML コメント / #585")]
        public void 記録はコードが通らなくなるまで持つ()
        {
            Assert.True(TimeSpan.FromMinutes(9) < TwoFactorCodeLedger.KeepOf("Email"));
            Assert.True(TimeSpan.FromMinutes(9) < TwoFactorCodeLedger.KeepOf("Phone"));
            Assert.True(TimeSpan.FromMinutes(9) < TwoFactorCodeLedger.KeepOf("MobileApp"));
            Assert.Equal(TwoFactorCodeLedger.AuthenticatorKeep, TwoFactorCodeLedger.KeepOf("Authenticator"));
            Assert.True(TimeSpan.FromSeconds(90) < TwoFactorCodeLedger.AuthenticatorKeep);
        }

        /// <summary>確かめるだけの範囲の中では記録せず、範囲を閉じると記録する</summary>
        [Fact]
        [Basis("設計：TwoFactorCodeLedger.VerifyOnly の XML コメント（プッシュの承認の口は記録しない） / #585")]
        public void 確かめるだけの範囲の中では記録しない()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });

            string user = "unit-" + Guid.NewGuid().ToString("N");
            DateTime now = DateTime.Now;

            using (TwoFactorCodeLedger.VerifyOnly())
            {
                Assert.True(TwoFactorCodeLedger.TryUse(user, "Email", "123456", now));
                Assert.True(TwoFactorCodeLedger.TryUse(user, "Email", "123456", now));
            }

            Assert.True(TwoFactorCodeLedger.TryUse(user, "Email", "123456", now));
            Assert.False(TwoFactorCodeLedger.TryUse(user, "Email", "0123456", now));
            Assert.True(TwoFactorCodeLedger.TryUse(user, "Phone", "123456", now));
        }
    }
}
