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
//* クラス名        ：AccountLinkConfirmedEmailTests
//* クラス日本語名  ：メアドが未確認の既存の利用者に結び付けないことのテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規作成（#642）
//**********************************************************************************

using System.Collections.Generic;

using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// 外部 ID（外部ログイン・ID 連携）を、メアドで既存の利用者に結び付けてよいか（`AccountLink.CheckLinkToExistingUser`。#140・#642）
    /// </summary>
    /// <remarks>
    /// **結び付ける先の利用者のメアドが未確認なら、設定（`RequireVerifiedEmailForAccountLinking`）によらず結び付けない**（#642）。
    /// 両版のコントローラが結び付けずに理由の画面を出すことは、E2E で測る。
    /// </remarks>
    public class AccountLinkConfirmedEmailTests
    {
        /// <summary>設定を入れる</summary>
        /// <param name="requireVerified">RequireVerifiedEmailForAccountLinking の値（null なら書かない）</param>
        private static void Configure(string requireVerified)
        {
            Dictionary<string, string> settings = new Dictionary<string, string>() { { "UserStoreType", "mem" } };

            if (requireVerified != null)
            {
                settings.Add("RequireVerifiedEmailForAccountLinking", requireVerified);
            }

            TestConfig.Set(settings);
        }

        /// <summary>結び付ける先のメアドが未確認なら、上流の email_verified と設定によらず結び付けない</summary>
        /// <param name="requireVerified">RequireVerifiedEmailForAccountLinking の値</param>
        /// <param name="emailVerified">上流の email_verified</param>
        [Theory]
        [InlineData(null, "true")]
        [InlineData("true", "true")]
        [InlineData("false", "true")]
        [InlineData("false", null)]
        [InlineData("false", "false")]
        [Basis("設計：AccountLink.CheckLinkToExistingUser のコメント / #642")]
        public void 結び付ける先のメアドが未確認なら設定によらず結び付けない(string requireVerified, string emailVerified)
        {
            AccountLinkConfirmedEmailTests.Configure(requireVerified);

            Assert.Equal(AccountLinkCheck.NeedsConfirmedLocalEmail,
                AccountLink.CheckLinkToExistingUser(emailVerified, existingEmailConfirmed: false));
        }

        /// <summary>結び付ける先のメアドが確認済みなら、従来どおり、上流の email_verified と設定で決める</summary>
        /// <param name="requireVerified">RequireVerifiedEmailForAccountLinking の値</param>
        /// <param name="emailVerified">上流の email_verified</param>
        /// <param name="expected">期待する判定</param>
        [Theory]
        [InlineData(null, "true", AccountLinkCheck.Ok)]
        [InlineData(null, "false", AccountLinkCheck.NeedsVerifiedEmail)]
        [InlineData(null, null, AccountLinkCheck.NeedsVerifiedEmail)]
        [InlineData("false", null, AccountLinkCheck.Ok)]
        [Basis("設計：AccountLink.CheckLinkToExistingUser のコメント / #140")]
        public void 結び付ける先のメアドが確認済みなら従来どおり決める(string requireVerified, string emailVerified, AccountLinkCheck expected)
        {
            AccountLinkConfirmedEmailTests.Configure(requireVerified);

            Assert.Equal(expected, AccountLink.CheckLinkToExistingUser(emailVerified, existingEmailConfirmed: true));
        }
    }
}
