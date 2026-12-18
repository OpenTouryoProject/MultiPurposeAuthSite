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
//* クラス名        ：PasswordDenyListTests
//* クラス日本語名  ：使わせないパスワード（PasswordDenyList・DenyListPasswordValidator）の単体テスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規作成（#567）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Identity;

using MultiPurposeAuthSite;
using MultiPurposeAuthSite.Password;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Password
{
    /// <summary>
    /// 利用者が決めるパスワードを、よく使われるパスワード（同梱の NCSC の上位 10 万件）・配備が足す一覧・文脈に固有の語と照らして断る
    /// （ASVS 5.0.0 6.2.4・6.2.11・6.2.12。#567）。登録・変更・リセットの画面で断ることは、E2E の `RT-567.1` が両版で測る。
    /// </summary>
    public class PasswordDenyListTests : IDisposable
    {
        /// <summary>一覧に無い、長いパスワード</summary>
        private const string Strong = "Correct-Horse-Battery-567";

        /// <summary>同梱の一覧だけ（配備が足す一覧なし）</summary>
        private static readonly HashSet<string> Builtin = PasswordDenyList.Load(null);

        /// <summary>設定（mem）</summary>
        public PasswordDenyListTests()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "PasswordContextWords", "MultiPurposeAuthSite,OpenTouryo" }
            });
        }

        /// <summary>設定を戻す</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>同梱の一覧（NCSC の上位 10 万件）を読み、よく使われるパスワードを、大文字・小文字を区別せずに断る</summary>
        [Fact]
        [Basis("ASVS 5.0.0 6.2.4")]
        public void よく使われるパスワードを断る()
        {
            //  **上位 3000 件以上**（6.2.4）。原本は 10 万行で、大文字・小文字だけが違う行と重なる行を除くと 97,850 件
            Assert.Equal(97850, Builtin.Count);

            foreach (string password in new string[] { "123456", "password", "password1", "12345678", "qwerty123", "PASSWORD1" })
            {
                Assert.Equal(PasswordDenyList.Reason.Common,
                    PasswordDenyList.Check(password, null, null, Builtin, null));
            }

            Assert.Equal(PasswordDenyList.Reason.None,
                PasswordDenyList.Check(Strong, null, null, Builtin, null));

            //  **空のパスワードは、長さの規則に任せる**
            Assert.Equal(PasswordDenyList.Reason.None,
                PasswordDenyList.Check("", null, null, Builtin, null));
        }

        /// <summary>設定の語・利用者名・メアドの @ の前を含むパスワードを断り、4 文字に満たない語は使わない</summary>
        [Fact]
        [Basis("ASVS 5.0.0 6.1.2 / 6.2.11")]
        public void 文脈に固有の語を含むパスワードを断る()
        {
            const string setting = "MultiPurposeAuthSite, OpenTouryo ,abc";

            //  設定の語（前後の空白を除く。大文字・小文字を区別しない）
            Assert.Equal(PasswordDenyList.Reason.ContextWord,
                PasswordDenyList.Check("my-opentouryo-2026", null, null, Builtin, setting));
            Assert.Equal(PasswordDenyList.Reason.ContextWord,
                PasswordDenyList.Check("MULTIPURPOSEAUTHSITE!", null, null, Builtin, setting));

            //  利用者名・メアドと、その @ の前
            Assert.Equal(PasswordDenyList.Reason.ContextWord,
                PasswordDenyList.Check("xx-Yamada.Taro-99", "yamada.taro@example.com", null, Builtin, null));
            Assert.Equal(PasswordDenyList.Reason.ContextWord,
                PasswordDenyList.Check("hanako-secret-99", "user0001", "Hanako@example.jp", Builtin, null));

            //  **4 文字に満たない語は使わない**（`abc`・利用者名 `bob`）
            Assert.Equal(PasswordDenyList.Reason.None,
                PasswordDenyList.Check("xabcx-" + Strong, "bob", "bob@example.com", Builtin, setting));

            Assert.Equal(new string[] { "OpenTouryo", "yamada.taro@example.com", "yamada.taro" },
                PasswordDenyList.ContextWords("yamada.taro@example.com", "YAMADA.TARO@example.com", " OpenTouryo ,abc").ToArray());
        }

        /// <summary>配備が足す一覧のファイルとも照らし、読めなければ同梱の一覧だけで続ける</summary>
        [Fact]
        [Basis("ASVS 5.0.0 6.2.12 / 設計：PasswordDenyList の remarks")]
        public void 配備が足す一覧とも照らす()
        {
            string path = Path.Combine(Path.GetTempPath(), "mpas-567-" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                File.WriteAllText(path, "leaked-only-567\r\n\nAnother-Leaked-567\n", new UTF8Encoding(false));

                HashSet<string> denied = PasswordDenyList.Load(path);
                Assert.Equal(Builtin.Count + 2, denied.Count);
                Assert.Equal(PasswordDenyList.Reason.Common,
                    PasswordDenyList.Check("LEAKED-ONLY-567", null, null, denied, null));
                Assert.Equal(PasswordDenyList.Reason.Common,
                    PasswordDenyList.Check("another-leaked-567", null, null, denied, null));
                Assert.Equal(PasswordDenyList.Reason.None,
                    PasswordDenyList.Check("leaked-only-567", null, null, Builtin, null));
            }
            finally
            {
                File.Delete(path);
            }

            //  **読めなければ、同梱の一覧だけ**（例外にしない）
            HashSet<string> fallback = PasswordDenyList.Load(path);
            Assert.Equal(Builtin.Count, fallback.Count);
        }

        /// <summary>net10.0 版の IPasswordValidator は、理由ごとの Code と説明で断り、当たらなければ通す</summary>
        [Fact]
        [Basis("ASVS 5.0.0 6.2.4 / 6.2.11")]
        public async Task 検証の部品で断る()
        {
            DenyListPasswordValidator validator = new DenyListPasswordValidator();
            ApplicationUser user = ApplicationUser.CreateUser("hanako.suzuki@example.com", "hanako.suzuki@example.com", true);

            IdentityResult common = await validator.ValidateAsync(null, user, "iloveyou");
            Assert.False(common.Succeeded);
            Assert.Equal(PasswordDenyList.CommonCode, common.Errors.Single().Code);
            Assert.False(string.IsNullOrEmpty(common.Errors.Single().Description));

            IdentityResult context = await validator.ValidateAsync(null, user, "Hanako.Suzuki-2026!");
            Assert.False(context.Succeeded);
            Assert.Equal(PasswordDenyList.ContextWordCode, context.Errors.Single().Code);

            //  **設定の語**（`PasswordContextWords`）
            IdentityResult setting = await validator.ValidateAsync(null, user, "opentouryo-" + Strong);
            Assert.Equal(PasswordDenyList.ContextWordCode, setting.Errors.Single().Code);

            Assert.True((await validator.ValidateAsync(null, user, Strong)).Succeeded);
        }

        /// <summary>雛形の穴埋めの値（`[...]`）を見分ける（管理者・テスト利用者を、その値で作らないため）</summary>
        [Fact]
        [Basis("#567")]
        public void 雛形の穴埋めの値を見分ける()
        {
            //  **雛形の値**（_appsettings.json・_app.config の AdministratorPWD・TestUserPWD）
            Assert.True(PasswordDenyList.IsPlaceholder("[Please fill in this input item.]"));
            Assert.True(PasswordDenyList.IsPlaceholder("[password of TestUser]"));
            Assert.True(PasswordDenyList.IsPlaceholder(" [x] "));

            Assert.False(PasswordDenyList.IsPlaceholder(Strong));
            Assert.False(PasswordDenyList.IsPlaceholder("[only-the-start"));
            Assert.False(PasswordDenyList.IsPlaceholder(""));
            Assert.False(PasswordDenyList.IsPlaceholder(null));
        }
    }
}
