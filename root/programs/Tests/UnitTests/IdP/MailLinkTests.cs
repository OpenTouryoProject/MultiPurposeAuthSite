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
//* クラス名        ：MailLinkTests
//* クラス日本語名  ：メールに書くリンクを、設定のサイトの URL から作る（MailLink）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/29  玄人 幸道         新規作成（#624）
//**********************************************************************************

using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// `MailLink.Of`（E2E は、`Host` を偽った要求のメールのリンクを測る。
    /// ここでは、基底の末尾の `/`・仮想ディレクトリの重なり・使えない基底と相対でない値を測る）
    /// </summary>
    public class MailLinkTests
    {
        /// <summary>基底とアプリの根からのパスをつなぐ（アプリのパスは重ねない）</summary>
        [Theory]
        [Basis("設計：MailLink の remarks / #624")]
        [InlineData("https://idp.example", "/Account/ResetPassword?userId=u&code=c", "", "https://idp.example/Account/ResetPassword?userId=u&code=c")]
        [InlineData("https://idp.example/", "/Account/ResetPassword?userId=u&code=c", "", "https://idp.example/Account/ResetPassword?userId=u&code=c")]
        [InlineData("https://idp.example", "/Account/ResetPassword", null, "https://idp.example/Account/ResetPassword")]
        [InlineData("https://idp.example", "/Account/ResetPassword", "/", "https://idp.example/Account/ResetPassword")]
        [InlineData("https://idp.example/MultiPurposeAuthSite", "/MultiPurposeAuthSite/Account/ResetPassword?code=c", "/MultiPurposeAuthSite", "https://idp.example/MultiPurposeAuthSite/Account/ResetPassword?code=c")]
        [InlineData("https://idp.example/MultiPurposeAuthSite", "/multipurposeauthsite/Account/ResetPassword", "/MultiPurposeAuthSite", "https://idp.example/MultiPurposeAuthSite/Account/ResetPassword")]
        [InlineData("https://idp.example/MultiPurposeAuthSite", "/MultiPurposeAuthSite?x=1", "/MultiPurposeAuthSite", "https://idp.example/MultiPurposeAuthSite/?x=1")]
        [InlineData("https://idp.example/MultiPurposeAuthSite", "/MultiPurposeAuthSite", "/MultiPurposeAuthSite", "https://idp.example/MultiPurposeAuthSite/")]
        [InlineData("https://idp.example/sub", "/MultiPurposeAuthSiteX/Account", "/MultiPurposeAuthSite", "https://idp.example/sub/MultiPurposeAuthSiteX/Account")]
        [InlineData("http://localhost:8080", "/Manage/EmailConfirmation?userId=u&code=c", "", "http://localhost:8080/Manage/EmailConfirmation?userId=u&code=c")]
        public void 基底とアプリの根からのパスをつなぐ(string root, string appRelativeUrl, string pathBase, string expected)
        {
            Assert.Equal(expected, MailLink.Of(root, appRelativeUrl, pathBase));
        }

        /// <summary>基底が使えない・相対でない値なら、リンクを作らない（null。要求の Host へ戻さない）</summary>
        [Theory]
        [Basis("設計：MailLink の remarks / #624")]
        [InlineData(null, "/Account/ResetPassword")]
        [InlineData("", "/Account/ResetPassword")]
        [InlineData("   ", "/Account/ResetPassword")]
        [InlineData("idp.example", "/Account/ResetPassword")]              // 絶対 URI でない
        [InlineData("/MultiPurposeAuthSite", "/Account/ResetPassword")]    // 相対
        [InlineData("ftp://idp.example", "/Account/ResetPassword")]        // http・https でない
        [InlineData("https://u:p@idp.example", "/Account/ResetPassword")]  // 利用者情報を持つ
        [InlineData("https://idp.example?x=1", "/Account/ResetPassword")]  // クエリを持つ
        [InlineData("https://idp.example#f", "/Account/ResetPassword")]    // フラグメントを持つ
        [InlineData("https://idp.example", null)]
        [InlineData("https://idp.example", "")]
        [InlineData("https://idp.example", "Account/ResetPassword")]       // `/` で始まらない
        [InlineData("https://idp.example", "//evil.example/Account")]      // ほかのホスト
        [InlineData("https://idp.example", "/\\evil.example/Account")]
        [InlineData("https://idp.example", "https://evil.example/Account")]
        public void 基底が使えない値ならリンクを作らない(string root, string appRelativeUrl)
        {
            Assert.Null(MailLink.Of(root, appRelativeUrl, ""));
        }
    }
}
