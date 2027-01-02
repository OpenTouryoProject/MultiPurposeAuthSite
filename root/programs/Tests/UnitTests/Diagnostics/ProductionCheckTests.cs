//**********************************************************************************
//* Copyright (C) 2027 Hitachi Solutions,Ltd.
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
//* クラス名        ：ProductionCheckTests
//* クラス日本語名  ：起動時の確かめのうち、サーバの秘密とする設定値（ProductionCheck.ServerSecretWarnings）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/02  玄人 幸道         新規作成（#649）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

using System;
using System.Collections.Generic;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Diagnostics
{
    /// <summary>
    /// `ProductionCheck.ServerSecretWarnings`（`UserStoreSecretPassword`・`SaltParameter` が、推測されにくい値か。#649）。
    /// **E2E は `mem` のストアで動く**ので、起動時の確かめ（`mem` でない構成だけ）は通らない。ここで判定を測る
    /// </summary>
    public class ProductionCheckTests : IDisposable
    {
        /// <summary>設定を戻す</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>暗号論的な乱数の 128 ビットを base64 で書いた長さ（22 文字）の値</summary>
        private const string Enough = "q3Xv9LpZ0aB7cD4eF1gH2i";

        /// <summary>空の UserStoreSecretPassword の警告</summary>
        private static string Empty
        {
            get
            {
                return MultiPurposeAuthSite.Resources.Diagnostics.CheckUserStoreSecretPasswordEmpty;
            }
        }

        /// <summary>短いか雛形の値の警告</summary>
        /// <param name="key">設定キー</param>
        /// <returns>警告の文面</returns>
        private static string Weak(string key)
        {
            return string.Format(MultiPurposeAuthSite.Resources.Diagnostics.CheckServerSecretWeak,
                key, ProductionCheck.MinLengthOfServerSecret);
        }

        /// <summary>下限は、128 ビットを base64 で書いた長さ</summary>
        [Fact]
        [Basis("設計：ProductionCheck.MinLengthOfServerSecret の remarks（128 ビットを base64 で書くと 22 文字）/ #649")]
        public void 下限は128ビットをbase64で書いた長さ()
        {
            Assert.Equal(22, ProductionCheck.MinLengthOfServerSecret);
            Assert.Equal(ProductionCheck.MinLengthOfServerSecret, ProductionCheckTests.Enough.Length);
        }

        /// <summary>どちらも十分な長さなら、警告しない</summary>
        [Fact]
        [Basis("設計：ProductionCheck.ServerSecretWarnings の remarks / #649")]
        public void 十分な値なら警告しない()
        {
            Assert.Empty(ProductionCheck.ServerSecretWarnings(ProductionCheckTests.Enough, ProductionCheckTests.Enough + "x"));
        }

        /// <summary>UserStoreSecretPassword が空なら、平文で保管することを知らせ、短い値の警告は出さない</summary>
        /// <param name="value">値</param>
        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [Basis("設計：ProductionCheck.ServerSecretWarnings の remarks（空は暗号化しない従来の振る舞いなので、別の文面）/ #649")]
        public void UserStoreSecretPasswordが空なら平文の警告(string value)
        {
            List<string> warnings = ProductionCheck.ServerSecretWarnings(value, ProductionCheckTests.Enough);

            Assert.Equal(new[] { ProductionCheckTests.Empty }, warnings);
        }

        /// <summary>UserStoreSecretPassword が短いか雛形の値なら、推測されうることを知らせる</summary>
        /// <param name="value">値</param>
        [Theory]
        [InlineData("a")]
        [InlineData("q3Xv9LpZ0aB7cD4eF1gH2")]
        [InlineData("                      ")]
        [InlineData("[Please fill in this input item.]")]
        [InlineData("[Please set a random string for each site.]")]
        [Basis("設計：ProductionCheck.ServerSecretWarnings の remarks / #649")]
        public void UserStoreSecretPasswordが短いか雛形なら警告(string value)
        {
            List<string> warnings = ProductionCheck.ServerSecretWarnings(value, ProductionCheckTests.Enough);

            Assert.Equal(new[] { ProductionCheckTests.Weak("UserStoreSecretPassword") }, warnings);
        }

        /// <summary>SaltParameter が短い（空を含む）か雛形の値なら、推測されうることを知らせる</summary>
        /// <param name="value">値</param>
        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("q3Xv9LpZ0aB7cD4eF1gH2")]
        [InlineData("[Please set a random string for each site.]")]
        [InlineData("[Please fill in this input item.]")]
        [Basis("設計：ProductionCheck.ServerSecretWarnings の remarks（推測されると、ほかのサイトが同じ pairwise の sub を作れる）/ #649")]
        public void SaltParameterが短いか雛形なら警告(string value)
        {
            List<string> warnings = ProductionCheck.ServerSecretWarnings(ProductionCheckTests.Enough, value);

            Assert.Equal(new[] { ProductionCheckTests.Weak("SaltParameter") }, warnings);
        }

        /// <summary>起動時の確かめ（WarnIfRisky）は、mem でない構成でだけ、サーバの秘密の警告を出す</summary>
        /// <param name="userStoreType">UserStoreType</param>
        /// <param name="expected">サーバの秘密の警告を出すか</param>
        [Theory]
        [InlineData("sql", true)]
        [InlineData("mem", false)]
        [Basis("設計：ProductionCheck の remarks（mem のときは何も言わない）/ 13_CONFIGURATION.md 11 節 / #649")]
        public void 起動時の確かめはmemでない構成でだけサーバの秘密を警告する(string userStoreType, bool expected)
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", userStoreType },
                { "UserStoreSecretPassword", "" },
                { "SaltParameter", "short" }
            });

            List<string> warnings = ProductionCheck.WarnIfRisky();

            Assert.Equal(expected, warnings.Contains(ProductionCheckTests.Empty));
            Assert.Equal(expected, warnings.Contains(ProductionCheckTests.Weak("SaltParameter")));
        }

        /// <summary>両方が外れていれば、両方を知らせる</summary>
        [Fact]
        [Basis("設計：ProductionCheck.ServerSecretWarnings の remarks / #649")]
        public void 両方が外れていれば両方を知らせる()
        {
            List<string> warnings = ProductionCheck.ServerSecretWarnings("", "[Please set a random string for each site.]");

            Assert.Equal(new[] { ProductionCheckTests.Empty, ProductionCheckTests.Weak("SaltParameter") }, warnings);
        }
    }
}
