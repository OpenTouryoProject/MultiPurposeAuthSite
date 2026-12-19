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
//* クラス名        ：SignInRateLimitPathTests
//* クラス日本語名  ：サインインの画面の送信元ごとの上限で数えるパス（RateLimitProvider.IsSignInPath）の単体テスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規作成（#569）
//**********************************************************************************

using MultiPurposeAuthSite.Util.Sts;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// サインインの画面の送信元ごとの上限（`RateLimitSignInPerIpPermits`。OWASP ASVS 5.0.0 6.3.1。#569）で数えるパス。
    /// **既定のルート `{controller}/{action}/{id?}` で Login のアクションに届くパスは、すべて数える**
    /// （完全一致だけで見ていたので、`/Account/Login/x` で上限を外せた。別モデルのレビュー）。E2E は `RT-569.1`。
    /// </summary>
    public class SignInRateLimitPathTests
    {
        /// <summary>Login のアクションに届くパスを数える</summary>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 6.3.1 / 設計：RateLimitProvider.IsSignInPath の XML コメント")]
        [InlineData("/Account/Login")]
        [InlineData("/Account/Login/")]
        [InlineData("Account/Login")]
        [InlineData("/account/login")]
        [InlineData("/Account/Login/569")]
        [InlineData("/Account/Login/a/b")]
        [InlineData("//Account//Login")]
        public void Loginに届くパスを数える(string path)
        {
            Assert.True(RateLimitProvider.IsSignInPath(path));
        }

        /// <summary>ほかのパスは数えない</summary>
        [Theory]
        [Basis("設計：RateLimitProvider.IsSignInPath の XML コメント")]
        [InlineData("/Account/LoginWithTwoFactorAuthenticator")]
        [InlineData("/Account/Logout")]
        [InlineData("/Account/Login2")]
        [InlineData("/Manage/Account/Login")]
        [InlineData("")]
        [InlineData(null)]
        public void ほかのパスは数えない(string path)
        {
            Assert.False(RateLimitProvider.IsSignInPath(path));
        }
    }
}
