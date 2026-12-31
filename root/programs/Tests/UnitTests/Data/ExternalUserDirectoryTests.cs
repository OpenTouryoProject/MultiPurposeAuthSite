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
//* クラス名        ：ExternalUserDirectoryTests
//* クラス日本語名  ：STS 専用モードの外のストアの差し込み口のテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/20  玄人 幸道         新規作成（#595）
//*  2026/12/31  玄人 幸道         空のパスワードを実装へ渡さないことを確かめるテストを足した（#641）
//**********************************************************************************

using System;
using System.Collections.Generic;

using MultiPurposeAuthSite;
using MultiPurposeAuthSite.Data;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Data
{
    /// <summary>
    /// STS 専用モードの外のストアの差し込み口（`ExternalUserDirectory`・`AdministratorUserDirectory`・`ExternalUser`。#595）
    /// </summary>
    public class ExternalUserDirectoryTests
    {
        /// <summary>テスト用の管理者</summary>
        private const string AdminUid = "Admin.User@example.test";

        /// <summary>テスト用のパスワード</summary>
        private const string AdminPwd = "Unit_test_pw_9f3c";

        /// <summary>設定を入れる</summary>
        private static void SetAdmin(string uid)
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "AdministratorUID", uid },
                { "AdministratorPWD", ExternalUserDirectoryTests.AdminPwd }
            });
        }

        /// <summary>空なら既定の実装、読めない型・実装していない型なら例外（黙って既定に倒さない）</summary>
        [Fact]
        [Basis("#595")]
        public void 型の名前から実装を作り読めなければ止める()
        {
            Assert.IsType<AdministratorUserDirectory>(ExternalUserDirectory.Create(""));
            Assert.IsType<AdministratorUserDirectory>(ExternalUserDirectory.Create("  "));
            Assert.IsType<AdministratorUserDirectory>(ExternalUserDirectory.Create(
                typeof(AdministratorUserDirectory).AssemblyQualifiedName));

            Assert.Throws<InvalidOperationException>(() =>
                ExternalUserDirectory.Create("Contoso.NoSuchDirectory, Contoso.NoSuchAssembly"));
            Assert.Throws<InvalidOperationException>(() =>
                ExternalUserDirectory.Create(typeof(string).AssemblyQualifiedName));
            Assert.Throws<InvalidOperationException>(() =>
                ExternalUserDirectory.Create(typeof(IExternalUserDirectory).AssemblyQualifiedName));
        }

        /// <summary>既定の実装の識別子は、引くたびに同じで、利用者名・メアド・Id のどれで引いても同じ利用者</summary>
        [Fact]
        [Basis("OIDC Core 1.0 §5.7 / #595")]
        public void 既定の実装は変わらない識別子の管理者を返す()
        {
            ExternalUserDirectoryTests.SetAdmin(ExternalUserDirectoryTests.AdminUid);
            AdministratorUserDirectory directory = new AdministratorUserDirectory();

            ExternalUser byEmail = directory.FindByEmail(ExternalUserDirectoryTests.AdminUid);
            ExternalUser byName = directory.FindByName("Admin.User");
            ExternalUser again = directory.FindByEmail(ExternalUserDirectoryTests.AdminUid);

            Assert.NotNull(byEmail);
            Assert.NotNull(byName);
            Assert.True(ExternalUser.IsUsable(byEmail));
            Assert.True(Guid.TryParse(byEmail.Id, out Guid _));
            Assert.Equal(byEmail.Id, byName.Id);
            Assert.Equal(byEmail.Id, again.Id);
            Assert.Equal("Admin.User", byEmail.UserName);
            Assert.Equal(ExternalUserDirectoryTests.AdminUid, byEmail.Email);
            Assert.Equal(byEmail.Id, directory.FindById(byEmail.Id).Id);
            Assert.Equal(byEmail.Id, directory.FindById(byEmail.Id.ToUpperInvariant()).Id);

            Assert.Null(directory.FindById(Guid.NewGuid().ToString()));
            Assert.Null(directory.FindByName("someone-else"));
            Assert.Null(directory.FindByEmail("someone-else@example.test"));
            Assert.Null(directory.FindByEmail("Admin.User"));
            Assert.Null(directory.FindByName(null));
            Assert.Null(directory.FindByEmail(""));

            //  **メアドの書き方（大文字小文字）が違っても、識別子は同じ**
            ExternalUserDirectoryTests.SetAdmin(ExternalUserDirectoryTests.AdminUid.ToLowerInvariant());
            Assert.Equal(byEmail.Id, new AdministratorUserDirectory().FindByEmail(
                ExternalUserDirectoryTests.AdminUid.ToLowerInvariant()).Id);

            //  **AdministratorUID を変えると、別の識別子（別の利用者）になる**（13_CONFIGURATION.md）
            ExternalUserDirectoryTests.SetAdmin("other.admin@example.test");
            Assert.NotEqual(byEmail.Id, new AdministratorUserDirectory().FindByEmail("other.admin@example.test").Id);
        }

        /// <summary>既定の実装は、設定のパスワードだけを、引いた管理者についてだけ通す</summary>
        [Fact]
        [Basis("#595")]
        public void 既定の実装は設定のパスワードだけを通す()
        {
            ExternalUserDirectoryTests.SetAdmin(ExternalUserDirectoryTests.AdminUid);
            AdministratorUserDirectory directory = new AdministratorUserDirectory();
            ExternalUser admin = directory.FindByEmail(ExternalUserDirectoryTests.AdminUid);

            Assert.True(directory.CheckPassword(admin, ExternalUserDirectoryTests.AdminPwd));
            Assert.False(directory.CheckPassword(admin, ExternalUserDirectoryTests.AdminPwd + "x"));
            Assert.False(directory.CheckPassword(admin, ""));
            Assert.False(directory.CheckPassword(admin, null));
            Assert.False(directory.CheckPassword(null, ExternalUserDirectoryTests.AdminPwd));
            Assert.False(directory.CheckPassword(new ExternalUser()
            {
                Id = Guid.NewGuid().ToString(), UserName = "x", Email = "x@example.test"
            }, ExternalUserDirectoryTests.AdminPwd));
        }

        /// <summary>`Users` の列に入らない利用者は、使えない利用者として扱う</summary>
        [Fact]
        [Basis("#595")]
        public void 列に入らない利用者は使わない()
        {
            Func<string, string, string, ExternalUser> u = (id, name, email) =>
                new ExternalUser() { Id = id, UserName = name, Email = email };

            Assert.True(ExternalUser.IsUsable(u(new string('a', 38), "n", "e@example.test")));
            Assert.True(ExternalUser.IsUsable(u("id", new string('n', 256), new string('e', 256))));
            Assert.False(ExternalUser.IsUsable(null));
            Assert.False(ExternalUser.IsUsable(u(new string('a', 39), "n", "e@example.test")));
            Assert.False(ExternalUser.IsUsable(u("", "n", "e@example.test")));
            Assert.False(ExternalUser.IsUsable(u("id", "", "e@example.test")));
            Assert.False(ExternalUser.IsUsable(u("id", "n", null)));
            Assert.False(ExternalUser.IsUsable(u("id", new string('n', 257), "e@example.test")));
            Assert.False(ExternalUser.IsUsable(u("id", "n", new string('e', 257))));
        }

        /// <summary>
        /// 空のパスワードは、外のストアの実装へ渡さずに断る（#641）。
        /// **どのパスワードも通す実装**（空のパスワードの simple bind を、認証なしの bind として通す LDAP サーバに、空を断らずに bind する実装）**でも通さない**
        /// </summary>
        [Fact]
        [Basis("RFC 4513 §5.1.2 / #641")]
        public void 空のパスワードは外のストアの実装へ渡さない()
        {
            AnyPasswordDirectory directory = new AnyPasswordDirectory();
            ApplicationUser user = ApplicationUser.CreateUser("ldapuser", "ldapuser@example.test", true);
            user.Id = AnyPasswordDirectory.Id;

            Assert.True(ExternalUserDirectory.CheckPassword(directory, user, "any"));
            Assert.Equal(1, directory.CheckedCount);

            Assert.False(ExternalUserDirectory.CheckPassword(directory, user, ""));
            Assert.False(ExternalUserDirectory.CheckPassword(directory, user, null));
            Assert.Equal(1, directory.CheckedCount);
        }

        /// <summary>どのパスワードも通す外のストア（空を断らずに bind する LDAP の実装の代わり）</summary>
        private sealed class AnyPasswordDirectory : IExternalUserDirectory
        {
            /// <summary>利用者の識別子</summary>
            public const string Id = "6f1d1d7e-5b0c-4c9e-9a49-0c0d6d2b6411";

            /// <summary>CheckPassword を呼ばれた回数</summary>
            public int CheckedCount { get; private set; }

            /// <inheritdoc/>
            public ExternalUser FindById(string id)
            {
                return id == AnyPasswordDirectory.Id
                    ? new ExternalUser() { Id = AnyPasswordDirectory.Id, UserName = "ldapuser", Email = "ldapuser@example.test", EmailConfirmed = true }
                    : null;
            }

            /// <inheritdoc/>
            public ExternalUser FindByName(string userName)
            {
                return null;
            }

            /// <inheritdoc/>
            public ExternalUser FindByEmail(string email)
            {
                return null;
            }

            /// <inheritdoc/>
            public bool CheckPassword(ExternalUser user, string password)
            {
                this.CheckedCount++;
                return true;
            }
        }
    }
}
