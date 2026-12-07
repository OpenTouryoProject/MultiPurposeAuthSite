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
//* クラス名        ：FrameOptionsTests
//* クラス日本語名  ：FrameOptions の単体テスト（付ける画面の判定と、CSP の値の作り方）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/05  玄人 幸道         新規作成（#475）
//**********************************************************************************

using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `FrameOptions`（E2E は画面の応答のヘッダを測り、ここで判定と CSP の値の境界を測る）
    /// </summary>
    public class FrameOptionsTests
    {
        /// <summary>form_post の応答の画面だけ付けない</summary>
        /// <param name="viewName">画面の名前</param>
        /// <param name="expected">付けるか</param>
        [Theory]
        [Basis("#475（設計：FrameOptions の remarks）")]
        [InlineData(null, true)]
        [InlineData("", true)]
        [InlineData("Login", true)]
        [InlineData("Error", true)]
        [InlineData("FormPost", false)]
        [InlineData("formpost", false)]
        public void form_postの画面だけ付けない(string viewName, bool expected)
        {
            Assert.Equal(expected, FrameOptions.AppliesTo(viewName));
        }

        /// <summary>CSP に frame-ancestors が無ければ 'self' を足し、在ればそのまま返す</summary>
        /// <param name="current">応答に既に在る値</param>
        /// <param name="expected">付ける値</param>
        [Theory]
        [Basis("OIDC Core 1.0 §3.1.2.3 / #475（設計：FrameOptions の remarks）")]
        [InlineData(null, "frame-ancestors 'self'")]
        [InlineData("", "frame-ancestors 'self'")]
        [InlineData("default-src 'self'", "default-src 'self'; frame-ancestors 'self'")]
        [InlineData("default-src 'self';", "default-src 'self'; frame-ancestors 'self'")]
        [InlineData("frame-ancestors 'none'", "frame-ancestors 'none'")]
        [InlineData("default-src 'self'; FRAME-ANCESTORS 'none'", "default-src 'self'; FRAME-ANCESTORS 'none'")]
        [InlineData("default-src 'self',frame-ancestors 'none'", "default-src 'self',frame-ancestors 'none'")]
        [InlineData("img-src frame-ancestors.example", "img-src frame-ancestors.example; frame-ancestors 'self'")]
        public void frame_ancestorsが無ければ足す(string current, string expected)
        {
            Assert.Equal(expected, FrameOptions.ContentSecurityPolicy(current));
        }
    }
}
