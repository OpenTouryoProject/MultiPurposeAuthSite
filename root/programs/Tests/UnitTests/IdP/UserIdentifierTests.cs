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
//* クラス名        ：UserIdentifierTests
//* クラス日本語名  ：UserIdentifier の単体テスト（外部から受けた名前とメアドの長さ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規作成（#516）
//*  2026/12/10  玄人 幸道         連携の鍵の長さ（IsWithinMaxLengthOfProviderKey）の境目を足した（#518）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// `UserIdentifier` の、ID 連携・外部ログインで作る利用者の名前とメアドの長さ（#516）
    /// </summary>
    /// <remarks>
    /// **E2E では測れない**（上流も画面で同じ上限を持つので、長い値を送らせる上流が無い。#516）。
    /// 断る画面への経路は、上流のコンテナで手で確かめた（#516 の完了コメント）。
    /// </remarks>
    public class UserIdentifierTests
    {
        /// <summary>上流の名前が画面の上限に収まれば、それを使う</summary>
        [Fact]
        [Basis("#516（設計：UserIdentifier.NewUserNameFromExternal の remarks）")]
        public void 上流の名前が上限に収まればそれを使う()
        {
            string name = new string('n', Const.MaxLengthOfUserName);

            Assert.Equal(name, UserIdentifier.NewUserNameFromExternal(name, "alice@example.com"));
        }

        /// <summary>上流の名前が上限を超えるか使えなければ、メアドの「@」より前を使う</summary>
        /// <param name="preferred">上流の名前</param>
        [Theory]
        [Basis("#516 / #151（設計：UserIdentifier.NewUserNameFromExternal の remarks）")]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("has@at")]
        [InlineData("LONG")]
        public void 上流の名前が使えなければメアドの前半を使う(string preferred)
        {
            if (preferred == "LONG")
            {
                preferred = new string('n', Const.MaxLengthOfUserName + 1);
            }

            Assert.Equal("alice", UserIdentifier.NewUserNameFromExternal(preferred, "alice@example.com"));
        }

        /// <summary>メアドの「@」より前が上限ちょうどなら使い、超えれば作らない（null）</summary>
        [Fact]
        [Basis("#516（設計：UserIdentifier.NewUserNameFromExternal の remarks）")]
        public void メアドの前半が上限を超えれば作らない()
        {
            string atLimit = new string('a', Const.MaxLengthOfUserName);
            string over = new string('a', Const.MaxLengthOfUserName + 1);

            Assert.Equal(atLimit, UserIdentifier.NewUserNameFromExternal(null, atLimit + "@example.com"));
            Assert.Null(UserIdentifier.NewUserNameFromExternal(null, over + "@example.com"));
            Assert.Null(UserIdentifier.NewUserNameFromExternal(new string('n', Const.MaxLengthOfUserName + 1), over + "@example.com"));
        }

        /// <summary>メアドの長さは、列の幅（256 文字）ちょうどまで入る</summary>
        [Fact]
        [Basis("#516 / #515（設計：UserIdentifier.IsWithinMaxLengthOfEmail の remarks。Email の列の幅）")]
        public void メアドは列の幅ちょうどまで入る()
        {
            string domain = "@example.com";

            Assert.Equal(256, Const.MaxLengthOfEmail);
            Assert.True(UserIdentifier.IsWithinMaxLengthOfEmail(new string('a', Const.MaxLengthOfEmail - domain.Length) + domain));
            Assert.False(UserIdentifier.IsWithinMaxLengthOfEmail(new string('a', Const.MaxLengthOfEmail + 1 - domain.Length) + domain));
            Assert.True(UserIdentifier.IsWithinMaxLengthOfEmail(null));
            Assert.True(UserIdentifier.IsWithinMaxLengthOfEmail(""));
        }

        /// <summary>連携の鍵の長さは、外部ログインの行の列の幅（256 文字）ちょうどまで入る</summary>
        [Fact]
        [Basis("#518 / OIDC Core 1.0 §2（sub は 255 文字以内）/ SAML Core §8.3.7（persistent な NameID は 256 文字以内）")]
        public void 連携の鍵は列の幅ちょうどまで入る()
        {
            Assert.Equal(256, Const.MaxLengthOfProviderKey);
            Assert.True(UserIdentifier.IsWithinMaxLengthOfProviderKey(new string('k', 255)));
            Assert.True(UserIdentifier.IsWithinMaxLengthOfProviderKey(new string('k', Const.MaxLengthOfProviderKey)));
            Assert.False(UserIdentifier.IsWithinMaxLengthOfProviderKey(new string('k', Const.MaxLengthOfProviderKey + 1)));
            Assert.True(UserIdentifier.IsWithinMaxLengthOfProviderKey(null));
            Assert.True(UserIdentifier.IsWithinMaxLengthOfProviderKey(""));
        }
    }
}
