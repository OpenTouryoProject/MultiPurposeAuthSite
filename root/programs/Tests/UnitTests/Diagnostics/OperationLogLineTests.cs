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
//* クラス名        ：OperationLogLineTests
//* クラス日本語名  ：操作ログの行を 1 行に保つ（Logging.ToOperationLine）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/02  玄人 幸道         新規作成（#657）
//**********************************************************************************

using MultiPurposeAuthSite.Log;

using System;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Diagnostics
{
    /// <summary>
    /// `Logging.ToOperationLine`（操作ログの書き出しの口 `MyOperationTrace` が、行の全体を 1 行に保つ。#657）。
    /// **制御文字を含む利用者名は、#657 の後は作れない**ので、既にいる利用者の名前が行を分けないことは、E2E ではなくここで測る
    /// </summary>
    public class OperationLogLineTests
    {
        /// <summary>利用者名の改行・制御文字で、行が分かれない（偽の行が行の頭から始まらない）</summary>
        /// <param name="separator">利用者名に入れる文字</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 16.4.1 / #657（設計：Logging.ToOperationLine の remarks）")]
        [InlineData("\r\n")]
        [InlineData("\n")]
        [InlineData("\r")]
        [InlineData("\u000B")]
        [InlineData("\u000C")]
        [InlineData("\u0085")]
        [InlineData("\u2028")]
        [InlineData("\u2029")]
        [InlineData("\u0000")]
        public void 利用者名の改行で行が分かれない(string separator)
        {
            string forged = "[2027-01-02 00:00:00,000] INFO - 1(admin) has signed in.";
            string line = Logging.ToOperationLine(string.Format(
                "{0}({1}) has signed up.", "1234", "alice" + separator + forged));

            foreach (char c in line)
            {
                Assert.False(c < '\u0020' || ('\u007F' <= c && c <= '\u009F') || c == '\u2028' || c == '\u2029',
                    "制御文字が残った：U+" + ((int)c).ToString("X4"));
            }

            Assert.StartsWith("1234(alice%", line);
            Assert.EndsWith(") has signed up.", line);
        }

        /// <summary>制御文字を含まない行は変わらない（, と % と タブも変えない）</summary>
        /// <param name="log">行</param>
        [Theory]
        [Basis("#657（設計：Logging.ToOperationLine の remarks）/ OpenTouryo#860（LogSanitizer.EncodeTrailingField）")]
        [InlineData("1234(alice) has signed up.")]
        [InlineData("An import of users by 1(admin): line 2, user bob, created.")]
        [InlineData("rate 100%, scope a b\tc")]
        [InlineData("山田 太郎 has signed in.")]
        [InlineData("")]
        [InlineData(null)]
        public void 制御文字を含まない行は変わらない(string log)
        {
            Assert.Equal(log, Logging.ToOperationLine(log));
        }

        /// <summary>符号化した文字は、UTF-8 のバイトの %XX で残る（何が入っていたかを読める）</summary>
        [Fact]
        [Basis("OpenTouryo#860（LogSanitizer.EncodeTrailingField の remarks）/ #657")]
        public void 符号化した文字は16進で残る()
        {
            Assert.Equal("a%0D%0Ab%C2%85c%E2%80%A8d", Logging.ToOperationLine("a\r\nb\u0085c\u2028d"));
        }
    }
}
