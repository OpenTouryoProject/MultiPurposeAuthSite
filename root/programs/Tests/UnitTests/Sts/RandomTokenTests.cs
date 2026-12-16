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
//* クラス名        ：RandomTokenTests
//* クラス日本語名  ：推測できない参照の値（RandomToken）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規作成（#541）
//**********************************************************************************

using System.Collections.Generic;
using System.Linq;
using System.Text;

using MultiPurposeAuthSite.Util.Sts;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `RandomToken`（E2E は、発行した `request_uri`・`refresh_token`・`device_code` の形を測る（`RT-541.1`）。
    /// ここでは、base32 の符号化と、作る値の長さ・字母・重ならないことを測る）
    /// </summary>
    public class RandomTokenTests
    {
        /// <summary>base32 の符号化は、RFC 4648 の試験ベクトル（を小文字にし、パディングを除いたもの）と一致する</summary>
        /// <param name="input">入力（ASCII）</param>
        /// <param name="expected">base32（小文字・パディング無し）</param>
        [Theory]
        [InlineData("", "")]
        [InlineData("f", "my")]
        [InlineData("fo", "mzxq")]
        [InlineData("foo", "mzxw6")]
        [InlineData("foob", "mzxw6yq")]
        [InlineData("fooba", "mzxw6ytb")]
        [InlineData("foobar", "mzxw6ytboi")]
        [Basis("RFC 4648 §10（BASE32 の試験ベクトル）・§6")]
        public void base32はRFC4648の試験ベクトルと一致する(string input, string expected)
        {
            Assert.Equal(expected, RandomToken.ToBase32(Encoding.ASCII.GetBytes(input)));
        }

        /// <summary>作る値は 160 ビット（32 文字の小文字の base32）で、保管の列（38 文字）に収まる</summary>
        [Fact]
        [Basis("RFC 6749 §10.10（2^-160 以下は SHOULD） / RFC 9126 §2.2 / 設計：RandomToken の XML コメント（小文字の base32・32 文字） / #541")]
        public void 作る値は160ビットの小文字のbase32で32文字()
        {
            Assert.Equal(160, RandomToken.Bytes * 8);

            for (int i = 0; i < 100; i++)
            {
                string value = RandomToken.Create();

                Assert.Equal(RandomToken.Length, value.Length);
                Assert.True(value.Length <= 38, "保管の列（RequestObject.Urn・DeviceAuthZData.DeviceCode）は 38 文字");
                Assert.True(value.All(c => RandomToken.Alphabet.IndexOf(c) >= 0), "字母の外の文字: " + value);
            }
        }

        /// <summary>作るたびに違う値になる</summary>
        [Fact]
        [Basis("RFC 6749 §10.10 / #541")]
        public void 作るたびに違う値になる()
        {
            HashSet<string> values = new HashSet<string>();

            for (int i = 0; i < 1000; i++)
            {
                Assert.True(values.Add(RandomToken.Create()), "同じ値ができた");
            }
        }
    }
}
