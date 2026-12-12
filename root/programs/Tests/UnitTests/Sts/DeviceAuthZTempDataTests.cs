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
//* クラス名        ：DeviceAuthZTempDataTests
//* クラス日本語名  ：デバイス認可の保管する要求の内容（TempData）の列の幅のテスト（#521）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規作成（#521）
//**********************************************************************************

using System;
using System.IO;
using System.Text.RegularExpressions;

using MultiPurposeAuthSite.Extensions.Sts;

using Newtonsoft.Json.Linq;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `DeviceAuthZProvider.SerializeTempData`（E2E は、長い scope を絞って保管することを測る。
    /// ここでは、絞っても列の幅（256 文字）を超えるとき、作らない（呼ぶ側が `invalid_request` で断る）ことの境目を測る。
    /// 種データに、そこまで長い `client_id` のクライアントが無いため）
    /// </summary>
    public class DeviceAuthZTempDataTests
    {
        /// <summary>JSON の固定部（`{"client_id":"","scope":""}`）の長さ</summary>
        private const int FixedPart = 27;

        /// <summary>列の幅ちょうど（256 文字）なら作る</summary>
        [Fact]
        [Basis("#521（DDL の DeviceAuthZData.TempData は 3 方言とも 256 文字）")]
        public void 列の幅ちょうどなら作る()
        {
            string scope = "openid email";
            string clientId = new string('c', DeviceAuthZProvider.MaxLengthOfTempData - FixedPart - scope.Length);

            string tempData = DeviceAuthZProvider.SerializeTempData(clientId, scope);

            Assert.NotNull(tempData);
            Assert.Equal(256, tempData.Length);
            Assert.Equal(clientId, (string)JObject.Parse(tempData)["client_id"]);
            Assert.Equal(scope, (string)JObject.Parse(tempData)["scope"]);
        }

        /// <summary>列の幅を 1 つ超える（257 文字）なら作らない</summary>
        [Fact]
        [Basis("#521 / RFC 8628 §3.2・RFC 6749 §5.2（呼ぶ側が invalid_request で断る）")]
        public void 列の幅を1つ超えるなら作らない()
        {
            string scope = "openid email";
            string clientId = new string('c', DeviceAuthZProvider.MaxLengthOfTempData - FixedPart - scope.Length + 1);

            Assert.Null(DeviceAuthZProvider.SerializeTempData(clientId, scope));
        }

        /// <summary>エスケープで長くなる分も数える</summary>
        [Fact]
        [Basis("#521（列に入るのは JSON にした後の文字列）")]
        public void エスケープで長くなる分も数える()
        {
            //  `"` は `\"` の 2 文字になる。JSON にする前は 256 文字に収まるが、した後は超える。
            string clientId = new string('"', 200);

            Assert.Null(DeviceAuthZProvider.SerializeTempData(clientId, ""));
        }

        /// <summary>定数の幅が、3 方言の DDL の列（DeviceAuthZData.TempData）の幅と一致する</summary>
        /// <param name="dialect">DDL のフォルダ</param>
        [Theory]
        [InlineData("sqlserver")]
        [InlineData("oracle")]
        [InlineData("pstgrs")]
        [Basis("#521（DDL を広げたら、定数も合わせる）")]
        public void 定数の幅がDDLの列の幅と一致する(string dialect)
        {
            string ddl = File.ReadAllText(DeviceAuthZTempDataTests.FindDdl(dialect));

            Match m = Regex.Match(ddl, @"\W?TempData\W?\s+\[?\w+\]?\((\d+)\)", RegexOptions.IgnoreCase);

            Assert.True(m.Success, dialect + " の TempData の列が読めない");
            Assert.Equal(DeviceAuthZProvider.MaxLengthOfTempData, int.Parse(m.Groups[1].Value));
        }

        /// <summary>scope が null なら、空の scope で作る</summary>
        [Fact]
        [Basis("#521（GetCode は scope を (scope ?? \"\") で読む）")]
        public void scopeがnullなら空のscopeで作る()
        {
            string tempData = DeviceAuthZProvider.SerializeTempData("client", null);

            Assert.Equal("", (string)JObject.Parse(tempData)["scope"]);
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
