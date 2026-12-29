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
//* クラス名        ：AcsUrlListTests
//* クラス日本語名  ：ACS URL（redirect_uri_saml）の入力の確かめ（AcsUrlList）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/29  玄人 幸道         新規作成（#625）
//**********************************************************************************

using MultiPurposeAuthSite.ViewModels;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Saml
{
    /// <summary>
    /// `AcsUrlListAttribute.IsAcceptable`（E2E は、管理画面が擬似スキームの ACS URL を断ること（`RT-625.1`）と、
    /// 擬似スキームの ACS URL の SP に応答を返さないこと（`RT-625.2`）を測る。ここでは、通す値と断る値の境目を測る）
    /// </summary>
    public class AcsUrlListTests
    {
        /// <summary>通す値（空・http・https の絶対 URI・test_self_saml。空白区切りの n 件）</summary>
        /// <param name="list">ACS URL の列</param>
        [Theory]
        [Basis("設計：AcsUrlListAttribute の remarks / #625")]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("https://sp.example/acs")]
        [InlineData("http://localhost:8080/acs")]
        [InlineData("HTTPS://SP.EXAMPLE/acs")]
        [InlineData("test_self_saml")]
        [InlineData("TEST_SELF_SAML")]
        [InlineData("https://sp.example/acs-a https://sp.example/acs-b")]
        [InlineData("test_self_saml https://sp.example/acs")]
        public void 通す(string list)
        {
            Assert.True(AcsUrlListAttribute.IsAcceptable(list));
        }

        /// <summary>断る値（擬似スキーム・ほかのスキーム・相対・n 件の中の 1 件）</summary>
        /// <param name="list">ACS URL の列</param>
        [Theory]
        [Basis("設計：AcsUrlListAttribute の remarks / #625")]
        [InlineData("javascript:alert(1)")]
        [InlineData("JavaScript:alert(1)")]
        [InlineData("data:text/html,x")]
        [InlineData("vbscript:x")]
        [InlineData("ftp://sp.example/acs")]
        [InlineData("file:///c:/acs")]
        [InlineData("/acs")]
        [InlineData("//sp.example/acs")]
        [InlineData("sp.example/acs")]
        [InlineData("https://sp.example/acs javascript:alert(1)")]
        [InlineData("test_self_samlx")]
        public void 断る(string list)
        {
            Assert.False(AcsUrlListAttribute.IsAcceptable(list));
        }
    }
}
