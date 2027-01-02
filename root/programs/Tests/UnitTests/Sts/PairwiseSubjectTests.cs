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
//* クラス名        ：PairwiseSubjectTests
//* クラス日本語名  ：pairwise の sub と SAML2 の persistent の NameID（HMAC と表）の単体テスト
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
using System.Reflection;
using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Util.Sts;
using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// pairwise の sub と SAML2 の persistent の NameID は、**戻せない HMAC-SHA256 で作り、表（`SubjectIdProvider`）でだけ引く**（#646）。
    /// </summary>
    /// <remarks>
    /// **#646 までは、OP だけが戻せる暗号化（AES-CBC。MAC なし）で作り、表に無い値を復号して引いていた**（OWASP ASVS 5.0.0 11.3.3）。
    /// **固定の値は、このコードではなく PowerShell の .NET の標準の `HMACSHA256`・`SHA256` で作った**（Open棟梁 の `GetHash` とは別の実装）。
    /// **表に記録できないときに出さずに断ることは、ここでは測らない**（`mem` の表は必ず書ける。DB のストアの書き込みの失敗を起こす足場が無い）。
    /// </remarks>
    public class PairwiseSubjectTests : IDisposable
    {
        /// <summary>秘密（`SaltParameter`）</summary>
        private const string Salt = "UnitTest_Salt";

        /// <summary>設定する</summary>
        public PairwiseSubjectTests()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "SaltParameter", PairwiseSubjectTests.Salt }
            });
        }

        /// <summary>設定を戻す</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>PPIDExtension の private static な口を呼ぶ</summary>
        /// <param name="name">メソッド名</param>
        /// <param name="args">引数</param>
        /// <returns>戻り値</returns>
        private static string Call(string name, params object[] args)
        {
            MethodInfo m = typeof(PPIDExtension).GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static);
            Assert.NotNull(m);

            try
            {
                return (string)m.Invoke(null, args);
            }
            catch (TargetInvocationException ex)
            {
                throw ex.InnerException;
            }
        }

        [Fact]
        [Basis("別実装：.NET の HMACSHA256・SHA256 と一致 / #646")]
        public void GeneratePPID_IsTheHmacOfTheSectorAndTheUser()
        {
            Assert.Equal("jsOpcNjfqe2Ekymdhd7y8k6f2KKWUE1bnq63C6lGYGU",
                PairwiseSubjectTests.Call("GeneratePPID", "client-a", "user-1"));
        }

        [Fact]
        [Basis("OIDC Core 1.0 §8.1（Sector ごとに違い、同じ Sector・同じ利用者なら同じ値） / #646")]
        public void GeneratePPID_IsStable_AndDiffersBySectorAndUser()
        {
            string a = PairwiseSubjectTests.Call("GeneratePPID", "client-a", "user-1");

            Assert.Equal(a, PairwiseSubjectTests.Call("GeneratePPID", "client-a", "user-1"));
            Assert.NotEqual(a, PairwiseSubjectTests.Call("GeneratePPID", "client-b", "user-1"));
            Assert.NotEqual(a, PairwiseSubjectTests.Call("GeneratePPID", "client-a", "user-2"));

            //  **つなぎ目をずらした組は、別の値**（Sector と利用者の間に 0x00 を置く）。
            Assert.NotEqual(
                PairwiseSubjectTests.Call("GeneratePPID", "ab", "c"),
                PairwiseSubjectTests.Call("GeneratePPID", "a", "bc"));
        }

        [Fact]
        [Basis("設計：PPIDExtension.GeneratePPID の remarks（秘密から導いた鍵の HMAC） / #646")]
        public void GeneratePPID_DependsOnTheSecret()
        {
            string a = PairwiseSubjectTests.Call("GeneratePPID", "client-a", "user-1");

            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "SaltParameter", "another" }
            });

            Assert.NotEqual(a, PairwiseSubjectTests.Call("GeneratePPID", "client-a", "user-1"));
        }

        [Fact]
        [Basis("別実装：.NET の SHA256 と一致 / 設計：Const.SectorSamlPrefix の remarks / #646")]
        public void SamlSectorOf_IsPrefixed_AndFitsTheColumn()
        {
            Assert.Equal("saml:LDWX6BcwjR1H8p_hk5vz9SLTGW0h5PXYIFJhvAcDbwY",
                PairwiseSubjectTests.Call("SamlSectorOf", "https://sp.example.com/metadata"));

            //  **Issuer が長くても、Sector の列（256 文字）に入る。**
            Assert.True(PairwiseSubjectTests.Call("SamlSectorOf", new string('x', 1000)).Length <= 256);
        }

        [Fact]
        [Basis("設計：SubjectIdProvider.GetOrAddRecorded の remarks（記録した値を返す） / #151 / #646")]
        public void GetOrAddRecorded_ReturnsTheRecordedValue()
        {
            string sector = "unit:" + Guid.NewGuid().ToString("N");

            Assert.Equal("first", SubjectIdProvider.GetOrAddRecorded(sector, "user-1", "first"));

            //  **記録した後は、作り方が変わっても（別の新しい値を渡しても）、記録した値を返す。**
            Assert.Equal("first", SubjectIdProvider.GetOrAddRecorded(sector, "user-1", "second"));
            Assert.Equal("user-1", SubjectIdProvider.GetUserId(sector, "first"));
        }

        [Theory]
        [InlineData("", "user-1", "sub")]
        [InlineData("sector", "", "sub")]
        [InlineData("sector", "user-1", "")]
        [Basis("設計：SubjectIdProvider.GetOrAddRecorded の remarks（記録できなければ空） / #646")]
        public void GetOrAddRecorded_ReturnsEmpty_WhenItCannotRecord(string sector, string userId, string newSub)
        {
            Assert.Equal("", SubjectIdProvider.GetOrAddRecorded(sector, userId, newSub));
        }

        [Fact]
        [Basis("設計：PPIDExtension.RecordedPPID の remarks / #646")]
        public void RecordedPPID_RecordsTheHmac_AndReturnsItOnTheNextCall()
        {
            string sector = "unit:" + Guid.NewGuid().ToString("N");
            string sub = PairwiseSubjectTests.Call("RecordedPPID", sector, "user-1");

            Assert.Equal(PairwiseSubjectTests.Call("GeneratePPID", sector, "user-1"), sub);
            Assert.Equal("user-1", SubjectIdProvider.GetUserId(sector, sub));
            Assert.Equal(sub, PairwiseSubjectTests.Call("RecordedPPID", sector, "user-1"));
        }

        [Fact]
        [Basis("設計：PPIDExtension.RecordedPPID の remarks（記録できなければ出さない） / #646")]
        public void RecordedPPID_Throws_WhenItCannotRecord()
        {
            Assert.Throws<InvalidOperationException>(
                () => PairwiseSubjectTests.Call("RecordedPPID", "", "user-1"));
        }
    }
}
