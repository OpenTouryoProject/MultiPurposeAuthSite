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
//* クラス名        ：UserSessionProviderTests
//* クラス日本語名  ：サインインしたセッションの記録の単体テスト（#579）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/21  玄人 幸道         新規作成（#579）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>サインインしたセッションの記録（`UserSessionProvider`）と、同時に持てる数の設定（#579）</summary>
    public class UserSessionProviderTests
    {
        /// <summary>同時に持てる数の設定の読み方（無い・読めない・0 以下なら 0 ＝ 上限なし）</summary>
        /// <param name="text">設定の値</param>
        /// <param name="expected">上限</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 7.1.2 / #579（設計：Config.MaxConcurrentSessionsPerUser の remarks。雛形は 0 ＝ 上限なし）")]
        [InlineData(null, 0)]
        [InlineData("", 0)]
        [InlineData("abc", 0)]
        [InlineData("0", 0)]
        [InlineData("-1", 0)]
        [InlineData("1.5", 0)]
        [InlineData("1", 1)]
        [InlineData("3", 3)]
        public void 同時に持てる数の設定の読み方(string text, int expected)
        {
            Assert.Equal(expected, Config.ParseMaxConcurrentSessionsPerUser(text));
        }

        /// <summary>画面に出す手がかりは、記録の識別子そのものではなく、識別子ごとに決まる</summary>
        [Fact]
        [Basis("#579（設計：UserSessionProvider.HandleOf の remarks。記録の識別子はチケットに書く値なので、画面に出さない）")]
        public void 手がかりは識別子を出さず識別子ごとに決まる()
        {
            string id = Guid.NewGuid().ToString("N");
            string other = Guid.NewGuid().ToString("N");

            Assert.Equal(UserSessionProvider.HandleOf(id), UserSessionProvider.HandleOf(id));
            Assert.NotEqual(UserSessionProvider.HandleOf(id), UserSessionProvider.HandleOf(other));
            Assert.DoesNotContain(id, UserSessionProvider.HandleOf(id));
            Assert.NotEqual(UserSessionProvider.HashOf(id), UserSessionProvider.HandleOf(id));
        }

        /// <summary>記録を作る</summary>
        private static UserSessionProvider.UserSession Session(string id, string stampHash, int minutesAgo)
        {
            return new UserSessionProvider.UserSession()
            {
                Id = id, UserId = "u", StampHash = stampHash,
                CreatedDate = DateTime.UtcNow.AddMinutes(-minutesAgo), LastUsedDate = DateTime.UtcNow.AddMinutes(-minutesAgo)
            };
        }

        [Theory]
        [Basis("OWASP ASVS 5.0.0 7.1.2 / #579（設計：UserSessionProvider.SessionsToEnd の remarks。いま作った 1 つを含めて max 個にし、最後に使った時刻の古いものから終える）")]
        [InlineData(0, "")]
        [InlineData(-1, "")]
        [InlineData(1, "a,b,c")]
        [InlineData(2, "a,b")]
        [InlineData(3, "a")]
        [InlineData(4, "")]
        [InlineData(10, "")]
        public void 同時に持てる数を超えたら最後に使った時刻の古いものから終える(int max, string expected)
        {
            //  いまの SecurityStamp の記録は、新しい順に c・b・a（a が最も古い）と、いま作った new。
            List<UserSessionProvider.UserSession> sessions = new List<UserSessionProvider.UserSession>()
            {
                Session("b", "now", 20), Session("new", "now", 0), Session("a", "now", 30), Session("c", "now", 10)
            };

            Assert.Equal(expected, string.Join(",", UserSessionProvider.SessionsToEnd(sessions, "now", "new", max)));
        }

        [Fact]
        [Basis("OWASP ASVS 5.0.0 7.1.2 / #579（設計：UserSessionProvider.SessionsToEnd の remarks。数えるのは、いまの SecurityStamp の記録だけ）")]
        public void 前のSecurityStampの記録は数えず終えない()
        {
            List<UserSessionProvider.UserSession> sessions = new List<UserSessionProvider.UserSession>()
            {
                Session("old1", "before", 90), Session("old2", "before", 80), Session("a", "now", 30), Session("new", "now", 0)
            };

            Assert.Empty(UserSessionProvider.SessionsToEnd(sessions, "now", "new", 2));
            Assert.Equal(new[] { "a" }, UserSessionProvider.SessionsToEnd(sessions, "now", "new", 1).ToArray());
        }
    }
}
