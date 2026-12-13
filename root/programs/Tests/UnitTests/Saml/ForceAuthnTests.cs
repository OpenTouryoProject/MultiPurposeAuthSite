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
//* クラス名        ：ForceAuthnTests
//* クラス日本語名  ：AuthnRequest の ForceAuthn・IsPassive を読む
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/13  玄人 幸道         新規作成（#535）
//**********************************************************************************

using System.Xml;

using MultiPurposeAuthSite.SamlProviders;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Saml
{
    /// <summary>
    /// CmnEndpoints.IsForceAuthn・IsPassive。**属性は xs:boolean**（`true`・`1` が真。`True` は字句として不正なので真にしない）。
    /// **E2E は `"true"` と属性なしだけを送る**ので、字句の組み合わせはここで確かめる（#535）。
    /// </summary>
    public class ForceAuthnTests
    {
        /// <summary>ForceAuthn の字句ごとの判定</summary>
        /// <param name="attribute">根の要素に付ける属性（無ければ空）</param>
        /// <param name="expected">true か</param>
        [Theory]
        [Basis("SAML Core 3.4.1 / #535")]
        [InlineData(" ForceAuthn=\"true\"", true)]
        [InlineData(" ForceAuthn=\"1\"", true)]
        [InlineData(" ForceAuthn=\" true \"", true)]
        [InlineData(" ForceAuthn=\"True\"", false)]
        [InlineData(" ForceAuthn=\"false\"", false)]
        [InlineData(" ForceAuthn=\"0\"", false)]
        [InlineData("", false)]
        public void ForceAuthnはtrueか1のときだけ真(string attribute, bool expected)
        {
            Assert.Equal(expected, CmnEndpoints.IsForceAuthn(ForceAuthnTests.Request(attribute)));
        }

        /// <summary>IsPassive の字句ごとの判定（ForceAuthn と取り違えない）</summary>
        /// <param name="attribute">根の要素に付ける属性（無ければ空）</param>
        /// <param name="expected">true か</param>
        [Theory]
        [Basis("SAML Core 3.4.1 / #535")]
        [InlineData(" IsPassive=\"true\"", true)]
        [InlineData(" IsPassive=\"1\"", true)]
        [InlineData(" IsPassive=\"false\"", false)]
        [InlineData(" ForceAuthn=\"true\"", false)]
        [InlineData("", false)]
        public void IsPassiveはtrueか1のときだけ真(string attribute, bool expected)
        {
            Assert.Equal(expected, CmnEndpoints.IsPassive(ForceAuthnTests.Request(attribute)));
        }

        /// <summary>読めていない要求（null）は false</summary>
        [Fact]
        [Basis("SAML Core 3.4.1 / #535")]
        public void 読めていない要求は偽()
        {
            Assert.False(CmnEndpoints.IsForceAuthn(null));
            Assert.False(CmnEndpoints.IsPassive(null));
        }

        /// <summary>要求の XML</summary>
        /// <param name="attribute">根の要素に付ける属性</param>
        /// <returns>XmlDocument</returns>
        private static XmlDocument Request(string attribute)
        {
            XmlDocument doc = new XmlDocument();
            doc.LoadXml("<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_a\" Version=\"2.0\""
                + attribute + "/>");
            return doc;
        }
    }
}
