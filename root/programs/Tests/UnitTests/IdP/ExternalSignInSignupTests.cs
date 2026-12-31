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
//* クラス名        ：ExternalSignInSignupTests
//* クラス日本語名  ：外部ログインで初めての利用者を作ってよいかの判定のテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/30  玄人 幸道         新規作成（#628）
//**********************************************************************************

using System.Collections.Generic;

using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// 外部ログイン（Google・Microsoft・Facebook・Twitter）で、初めての利用者を作ってよいか（`AccountLink.MayCreateUserOnExternalSignIn`。#628）
    /// </summary>
    /// <remarks>
    /// **E2E には外部ログインの相手が無い**ので、両版のコントローラが使う判定をここで測る。
    /// </remarks>
    public class ExternalSignInSignupTests
    {
        /// <summary>EnableSignupProcess=false なら作らない。true なら作る</summary>
        /// <param name="enableSignupProcess">EnableSignupProcess の値</param>
        /// <param name="expected">作ってよいか</param>
        [Theory]
        [InlineData("false", false)]
        [InlineData("False", false)]
        [InlineData("true", true)]
        [Basis("#628 / 設計：AccountLink.MayCreateUserOnExternalSignIn の remarks")]
        public void サインアップを止めた配備では外部ログインで利用者を作らない(string enableSignupProcess, bool expected)
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "EnableSignupProcess", enableSignupProcess }
            });

            Assert.Equal(expected, AccountLink.MayCreateUserOnExternalSignIn());
        }
    }
}
