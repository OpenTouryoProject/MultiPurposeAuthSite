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
//* クラス名        ：TwoFactorPushProviderTests
//* クラス日本語名  ：2FA のプッシュの承認を試みに結び付ける部品（TwoFactorPushProvider）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（#560）
//**********************************************************************************

using System;

using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// `TwoFactorPushProvider`（E2E は、同じ利用者の 2 つのブラウザで、通知を出したブラウザだけが受け取ることを測る（`RT-560.1`）。
    /// ここでは、ほかの利用者の試み・作っていない試み・1 回だけ受け取ること・送り直しで捨てた試みを測る）
    /// </summary>
    public class TwoFactorPushProviderTests
    {
        /// <summary>テストごとに重ならない利用者の Id</summary>
        private static string NewUserId()
        {
            return "u-" + Guid.NewGuid().ToString("N");
        }

        /// <summary>試みの値は、試みごとに違う</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 6.6.2 / 設計：TwoFactorPushProvider の XML コメント / #560")]
        public void 試みの値は試みごとに違う()
        {
            string user = NewUserId();

            string a = TwoFactorPushProvider.Issue(user);
            string b = TwoFactorPushProvider.Issue(user);

            Assert.False(string.IsNullOrEmpty(a));
            Assert.NotEqual(a, b);
            Assert.Null(TwoFactorPushProvider.Issue(null));
        }

        /// <summary>承認は、その試みの値と利用者の両方が合うときだけ、1 回だけ受け取れる</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 6.6.2・6.5.1 / #560")]
        public void 承認は試みと利用者が合うときだけ1回受け取れる()
        {
            string user = NewUserId();
            string a = TwoFactorPushProvider.Issue(user);
            string b = TwoFactorPushProvider.Issue(user);

            Assert.True(TwoFactorPushProvider.Approve(user, a, "123456"));

            Assert.Null(TwoFactorPushProvider.Receive(user, b));            // 同じ利用者のほかの試み
            Assert.Null(TwoFactorPushProvider.Receive(NewUserId(), a));     // ほかの利用者
            Assert.Null(TwoFactorPushProvider.Receive(user, null));         // 試みの値が無い

            Assert.Equal("123456", TwoFactorPushProvider.Receive(user, a));
            Assert.Null(TwoFactorPushProvider.Receive(user, a));            // 2 回目
        }

        /// <summary>まだ承認されていない試みは、問い合わせても消えない</summary>
        [Fact]
        [Basis("設計：TwoFactorPushProvider.Receive の XML コメント / #560")]
        public void まだ承認されていない試みは問い合わせても消えない()
        {
            string user = NewUserId();
            string a = TwoFactorPushProvider.Issue(user);

            Assert.Null(TwoFactorPushProvider.Receive(user, a));
            Assert.True(TwoFactorPushProvider.Approve(user, a, "654321"));
            Assert.Equal("654321", TwoFactorPushProvider.Receive(user, a));
        }

        /// <summary>作っていない試み・ほかの利用者の試みの承認は、記録しない</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 6.6.2 / 設計：TwoFactorPushProvider.Approve の XML コメント / #560")]
        public void 作っていない試みとほかの利用者の試みの承認は記録しない()
        {
            string user = NewUserId();
            string other = NewUserId();
            string a = TwoFactorPushProvider.Issue(user);

            Assert.False(TwoFactorPushProvider.Approve(user, "not-issued", "123456"));
            Assert.False(TwoFactorPushProvider.Approve(other, a, "123456"));
            Assert.False(TwoFactorPushProvider.Approve(user, a, ""));
            Assert.False(TwoFactorPushProvider.Approve(user, null, "123456"));

            // ほかの利用者の承認で、試みが壊れていない
            Assert.Null(TwoFactorPushProvider.Receive(user, a));
            Assert.True(TwoFactorPushProvider.Approve(user, a, "123456"));
            Assert.Equal("123456", TwoFactorPushProvider.Receive(user, a));
        }

        /// <summary>捨てた試み（同じブラウザの送り直し）の承認は記録せず、ほかの利用者は捨てられない</summary>
        [Fact]
        [Basis("設計：TwoFactorPushProvider.Discard の XML コメント / #560")]
        public void 捨てた試みの承認は記録せずほかの利用者は捨てられない()
        {
            string user = NewUserId();
            string a = TwoFactorPushProvider.Issue(user);
            string b = TwoFactorPushProvider.Issue(user);

            TwoFactorPushProvider.Discard(user, a);
            Assert.False(TwoFactorPushProvider.Approve(user, a, "123456"));

            TwoFactorPushProvider.Discard(NewUserId(), b);
            Assert.True(TwoFactorPushProvider.Approve(user, b, "123456"));
        }
    }
}
