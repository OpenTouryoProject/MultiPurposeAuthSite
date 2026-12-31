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
//* クラス名        ：UserImportTests
//* クラス日本語名  ：利用者の一括取り込みの、一覧の読み方と行ごとの確かめのテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規作成（#640）
//**********************************************************************************

using System.Collections.Generic;
using System.Linq;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// 利用者の一括取り込みの、一覧の読み方と行ごとの確かめ（`UserImport`。#640）
    /// </summary>
    /// <remarks>
    /// **一覧の形・行ごとの断り・行の数の上限を、ここで測る。**
    /// 両版の管理画面（`/UsersAdmin/Import`）が利用者を作ること・既に在る利用者を飛ばすことは、E2E で測る。
    /// </remarks>
    public class UserImportTests
    {
        /// <summary>一覧を読む（上限は既定）</summary>
        private static List<UserImportRow> Parse(string text)
        {
            Assert.True(UserImport.TryParse(text, UserImport.DefaultMaxRows, out List<UserImportRow> rows));
            return rows;
        }

        /// <summary>1 行は「利用者名,メアド[,ロール]」。ロールは ; で区切り、空なら User。見出しと空の行は飛ばす</summary>
        [Fact]
        [Basis("設計：UserImport の remarks / #640")]
        public void 一覧は利用者名とメアドとロールの行で見出しと空の行を飛ばす()
        {
            List<UserImportRow> rows = Parse(
                "UserName,Email,Roles\r\n" +
                "alice, alice@corp.example \r\n" +
                "\r\n" +
                "bob,bob@corp.example,User;Sales;user\n" +
                "carol,carol@corp.example,");

            Assert.Equal(3, rows.Count);
            Assert.All(rows, x => Assert.Null(x.Refusal));

            Assert.Equal(2, rows[0].LineNumber);
            Assert.Equal("alice", rows[0].UserName);
            Assert.Equal("alice@corp.example", rows[0].Email);
            Assert.Equal(new[] { Const.Role_User }, rows[0].Roles);

            Assert.Equal(4, rows[1].LineNumber);
            Assert.Equal(new[] { "User", "Sales" }, rows[1].Roles);

            Assert.Equal(new[] { Const.Role_User }, rows[2].Roles);
        }

        /// <summary>見出しは最初の行だけ。2 行目以降の UserName は利用者名として読む</summary>
        [Fact]
        [Basis("設計：UserImport の remarks / #640")]
        public void 見出しは最初の行だけ()
        {
            List<UserImportRow> rows = Parse("alice,alice@corp.example\nUserName,u@corp.example");

            Assert.Equal(2, rows.Count);
            Assert.Equal("UserName", rows[1].UserName);
        }

        /// <summary>読めない行は、理由を付けて断る（ほかの行は通る）</summary>
        /// <param name="line">行</param>
        /// <param name="expected">断る理由</param>
        [Theory]
        [InlineData("alice", UserImportOutcome.InvalidColumns)]
        [InlineData("alice,a@corp.example,User,extra", UserImportOutcome.InvalidColumns)]
        [InlineData("\"alice\",a@corp.example", UserImportOutcome.InvalidColumns)]
        [InlineData(",a@corp.example", UserImportOutcome.InvalidUserName)]
        [InlineData("a@b,a@corp.example", UserImportOutcome.InvalidUserName)]
        [InlineData("a\u0001b,a@corp.example", UserImportOutcome.InvalidUserName)]
        [InlineData("alice,", UserImportOutcome.InvalidEmail)]
        [InlineData("alice,not-an-email", UserImportOutcome.InvalidEmail)]
        [InlineData("alice,a b@corp.example", UserImportOutcome.InvalidEmail)]
        [Basis("設計：UserImport の remarks / #151（利用者名に @ を使わない）/ #515（メアドの形）/ #640")]
        public void 読めない行は理由を付けて断る(string line, UserImportOutcome expected)
        {
            List<UserImportRow> rows = Parse(line + "\nok,ok@corp.example");

            Assert.Equal(expected, rows[0].Refusal);
            Assert.Null(rows[1].Refusal);
        }

        /// <summary>利用者名とメアドの長さは、画面と列の幅の上限まで</summary>
        [Fact]
        [Basis("#516（利用者名の上限）/ #515（メアドの列の幅）/ #640")]
        public void 長すぎる利用者名とメアドは断る()
        {
            string name = new string('a', Const.MaxLengthOfUserName);
            string local = new string('b', 64);
            string domain = new string('c', Const.MaxLengthOfEmail - 64 - 1 - ".example".Length) + ".example";
            string email = local + "@" + domain;

            Assert.Equal(Const.MaxLengthOfEmail, email.Length);

            List<UserImportRow> rows = Parse(
                name + ",n@corp.example\n" +
                name + "x,x@corp.example\n" +
                "e1," + email + "\n" +
                "e2,x" + email);

            Assert.Null(rows[0].Refusal);
            Assert.Equal(UserImportOutcome.InvalidUserName, rows[1].Refusal);
            Assert.NotEqual(UserImportOutcome.InvalidEmail, rows[2].Refusal);
            Assert.Equal(UserImportOutcome.InvalidEmail, rows[3].Refusal);
        }

        /// <summary>同じ利用者名か同じメアドが一覧の中で重なる行は、どれも断る（大文字小文字は区別しない）</summary>
        [Fact]
        [Basis("設計：UserImport の remarks / #640")]
        public void 一覧の中で重なる行はどれも断る()
        {
            List<UserImportRow> rows = Parse(
                "alice,a1@corp.example\n" +
                "ALICE,a2@corp.example\n" +
                "bob,b@corp.example\n" +
                "carol,B@Corp.Example\n" +
                "dave,d@corp.example\n" +
                "bad@name,d@corp.example");

            Assert.Equal(UserImportOutcome.DuplicateInList, rows[0].Refusal);
            Assert.Equal(UserImportOutcome.DuplicateInList, rows[1].Refusal);
            Assert.Equal(UserImportOutcome.DuplicateInList, rows[2].Refusal);
            Assert.Equal(UserImportOutcome.DuplicateInList, rows[3].Refusal);

            // **読めない行とは重ねて数えない**（読めない行は、先に理由が付いている）
            Assert.Null(rows[4].Refusal);
            Assert.Equal(UserImportOutcome.InvalidUserName, rows[5].Refusal);
        }

        /// <summary>行の数が上限を超えたら、何も読まない（空の行・見出しは数えない）</summary>
        [Fact]
        [Basis("設計：Config.UsersImportMaxRows の remarks / #640")]
        public void 行の数が上限を超えたら何も読まない()
        {
            string three = "UserName,Email\na,a@corp.example\n\nb,b@corp.example\nc,c@corp.example\n";

            Assert.True(UserImport.TryParse(three, 3, out List<UserImportRow> within));
            Assert.Equal(3, within.Count);

            Assert.False(UserImport.TryParse(three, 2, out List<UserImportRow> over));
            Assert.Empty(over);
        }

        /// <summary>空の一覧は、0 行として読む</summary>
        /// <param name="text">一覧</param>
        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("\r\n \r\n")]
        [InlineData("UserName,Email")]
        [Basis("設計：UserImport の remarks / #640")]
        public void 空の一覧は0行(string text)
        {
            Assert.Empty(Parse(text));
        }

        /// <summary>管理のロールは、在っても付けない。在らないロールは断る。在るロールは、その名前にそろえる</summary>
        /// <param name="roles">行のロール</param>
        /// <param name="expected">断る理由（通れば null）</param>
        /// <param name="resolved">そろえたロール（通ったときだけ）</param>
        [Theory]
        [InlineData("user;SALES", null, "User Sales")]
        [InlineData("User;SystemAdmin", UserImportOutcome.AdministrativeRole, null)]
        [InlineData("admin", UserImportOutcome.AdministrativeRole, null)]
        [InlineData("User;NoSuchRole", UserImportOutcome.UnknownRole, null)]
        [Basis("設計：UserImport.CheckRoles の remarks / #640（管理のロールは付けない）")]
        public void 管理のロールと在らないロールは断る(string roles, UserImportOutcome? expected, string resolved)
        {
            UserImportRow row = Parse("alice,a@corp.example," + roles).Single();
            string[] existing = new[] { Const.Role_SystemAdmin, Const.Role_Admin, Const.Role_User, "Sales" };

            Assert.Equal(expected, UserImport.CheckRoles(row, existing));

            if (expected == null)
            {
                Assert.Equal(resolved, string.Join(" ", row.Roles));
            }
        }

        /// <summary>上限の設定は、未設定・読めない値・0 以下なら 1000</summary>
        /// <param name="value">UsersImportMaxRows の値</param>
        /// <param name="expected">上限</param>
        [Theory]
        [InlineData(null, 1000)]
        [InlineData("", 1000)]
        [InlineData("x", 1000)]
        [InlineData("0", 1000)]
        [InlineData("-5", 1000)]
        [InlineData("50", 50)]
        [Basis("設計：Config.UsersImportMaxRows の remarks / #640")]
        public void 上限の設定の既定は1000(string value, int expected)
        {
            Dictionary<string, string> config = new Dictionary<string, string>() { { "UserStoreType", "mem" } };

            if (value != null)
            {
                config["UsersImportMaxRows"] = value;
            }

            TestConfig.Set(config);
            Assert.Equal(expected, Config.UsersImportMaxRows);
        }
    }
}
