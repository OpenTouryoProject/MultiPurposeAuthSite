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
//* クラス名        ：DeviceTokenLengthTests
//* クラス日本語名  ：device_token の長さの上限と DDL の列の幅のテスト（#522）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/12  玄人 幸道         新規作成（#522）
//**********************************************************************************

using System;
using System.IO;
using System.Text.RegularExpressions;

using MultiPurposeAuthSite.Co;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Data
{
    /// <summary>
    /// `Const.MaxLengthOfDeviceToken` が、保存する列（`Users.DeviceToken`）の幅に収まること（#522）。
    /// **超える値は Oracle・PostgreSQL のストアで 500 になっていた。** DDL を変えたら、定数も合わせる。
    /// </summary>
    public class DeviceTokenLengthTests
    {
        /// <summary>上限は、Oracle・PostgreSQL の列の幅と一致する</summary>
        /// <param name="dialect">DDL のフォルダ</param>
        [Theory]
        [InlineData("oracle")]
        [InlineData("pstgrs")]
        [Basis("#522（最も狭い方言の列の幅に合わせる）")]
        public void 上限は列の幅と一致する(string dialect)
        {
            Assert.Equal(Const.MaxLengthOfDeviceToken, int.Parse(DeviceTokenLengthTests.WidthOf(dialect)));
        }

        /// <summary>SQL Server の列は max（上限に収まる）</summary>
        [Fact]
        [Basis("#522")]
        public void SQLServerの列はmax()
        {
            Assert.Equal("max", DeviceTokenLengthTests.WidthOf("sqlserver"));
        }

        /// <summary>DDL の DeviceToken の列の幅</summary>
        /// <param name="dialect">DDL のフォルダ</param>
        /// <returns>幅（数か max）</returns>
        private static string WidthOf(string dialect)
        {
            string ddl = File.ReadAllText(DeviceTokenLengthTests.FindDdl(dialect));

            Match m = Regex.Match(ddl, @"\W?DeviceToken\W?\s+\[?\w+\]?\((\d+|max)\)", RegexOptions.IgnoreCase);

            Assert.True(m.Success, dialect + " の DeviceToken の列が読めない");

            return m.Groups[1].Value.ToLowerInvariant();
        }

        /// <summary>DDL のファイルを、実行フォルダから上へたどって探す（UserStoreDdlTests と同じ）</summary>
        /// <param name="dialect">DDL のフォルダ</param>
        /// <returns>パス</returns>
        private static string FindDdl(string dialect)
        {
            string relative = Path.Combine("root", "files", "resource", "MultiPurposeAuthSite", "Sql", dialect, "Create_UserStore.sql");

            for (DirectoryInfo dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
            {
                string path = Path.Combine(dir.FullName, relative);
                if (File.Exists(path))
                {
                    return path;
                }
            }

            throw new FileNotFoundException(relative);
        }
    }
}
