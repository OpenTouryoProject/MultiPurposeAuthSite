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
//* クラス名        ：TwoFactorRequirementTests
//* クラス日本語名  ：2FA を求める利用者の判定（TwoFactorRequirement）の単体テスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規作成（#569）
//**********************************************************************************

using System;
using System.Collections.Generic;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// 2FA を求める利用者（`RequireTwoFactorFor`）の判定（OWASP ASVS 5.0.0 6.3.3。#569）。
    /// 画面で先へ進めないこと・パスキーのセッションが通ることは、E2E の `RT-569.4`・`RT-569.5` が測る（`RequireTwoFactorFor=all` で単独で回す）。
    /// </summary>
    public class TwoFactorRequirementTests : IDisposable
    {
        /// <summary>設定を戻す</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>設定する</summary>
        /// <param name="scope">RequireTwoFactorFor</param>
        private static void Configure(string scope)
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "RequireTwoFactorFor", scope },
                { "EnableEditingOfUserAttribute", "true" },
                { "CanEdit2FA", "true" }
            });
        }

        /// <summary>none は誰にも求めず、admin は SystemAdmin・Admin だけ、all はすべての利用者に求め、綴りの誤りは all として扱う</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 6.3.3 / 設計：TwoFactorRequirement・Config.RequireTwoFactorFor の XML コメント")]
        public void 求める利用者の範囲()
        {
            List<string> user = new List<string>() { Const.Role_User };
            List<string> admin = new List<string>() { Const.Role_Admin };
            List<string> systemAdmin = new List<string>() { Const.Role_SystemAdmin, Const.Role_User };

            TwoFactorRequirementTests.Configure("none");
            Assert.False(TwoFactorRequirement.AppliesTo(systemAdmin));

            TwoFactorRequirementTests.Configure("");
            Assert.False(TwoFactorRequirement.AppliesTo(systemAdmin));

            TwoFactorRequirementTests.Configure("admin");
            Assert.False(TwoFactorRequirement.AppliesTo(user));
            Assert.True(TwoFactorRequirement.AppliesTo(admin));
            Assert.True(TwoFactorRequirement.AppliesTo(systemAdmin));

            TwoFactorRequirementTests.Configure("ALL");
            Assert.True(TwoFactorRequirement.AppliesTo(user));

            TwoFactorRequirementTests.Configure("al");
            Assert.True(TwoFactorRequirement.AppliesTo(user));
        }

        /// <summary>2FA を有効にする画面が使えない配備（EnableEditingOfUserAttribute・CanEdit2FA が false）では求めない</summary>
        [Fact]
        [Basis("設計：TwoFactorRequirement の XML コメント（2FA を有効にする画面が無いと、誰も先へ進めなくなる）")]
        public void 画面で有効にできない配備では求めない()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "RequireTwoFactorFor", "all" },
                { "EnableEditingOfUserAttribute", "false" },
                { "CanEdit2FA", "true" }
            });
            Assert.False(TwoFactorRequirement.AppliesTo(new List<string>() { Const.Role_User }));

            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "RequireTwoFactorFor", "all" },
                { "EnableEditingOfUserAttribute", "true" },
                { "CanEdit2FA", "false" }
            });
            Assert.False(TwoFactorRequirement.AppliesTo(new List<string>() { Const.Role_User }));
        }

        /// <summary>2FA を有効にするまでの間に使えるのは、2FA の設定・パスキーの登録・サインイン・サインアウト・エラーの画面だけで、認可エンドポイントは使えない</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 6.3.3 / 設計：TwoFactorRequirement の XML コメント")]
        public void 有効にするまでの間に使える画面()
        {
            Assert.True(TwoFactorRequirement.IsAllowedWhileEnrolling("Manage", "Index"));
            Assert.True(TwoFactorRequirement.IsAllowedWhileEnrolling("manage", "enabletwofactorauthentication"));
            Assert.True(TwoFactorRequirement.IsAllowedWhileEnrolling("Manage", "AddWebAuthnData"));
            Assert.True(TwoFactorRequirement.IsAllowedWhileEnrolling("Account", "Logout"));
            Assert.True(TwoFactorRequirement.IsAllowedWhileEnrolling("Error", "Index"));

            Assert.False(TwoFactorRequirement.IsAllowedWhileEnrolling("Account", "OAuth2Authorize"));
            Assert.False(TwoFactorRequirement.IsAllowedWhileEnrolling("Manage", "ConsentGrants"));
            Assert.False(TwoFactorRequirement.IsAllowedWhileEnrolling("UsersAdmin", "Index"));
            Assert.False(TwoFactorRequirement.IsAllowedWhileEnrolling(null, null));
        }

        /// <summary>2FA を有効にした利用者か、パスキーでサインインしたセッションだけが満たす</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 6.3.3 / 設計：TwoFactorRequirement の XML コメント（パスキーは多要素として扱う）")]
        public void 満たすセッション()
        {
            Dictionary<string, string> passkey = new Dictionary<string, string>()
            {
                { TwoFactorRequirement.SignedInWithKey, TwoFactorRequirement.Passkey }
            };
            Dictionary<string, string> other = new Dictionary<string, string>()
            {
                { TwoFactorRequirement.SignedInWithKey, "pwd" }
            };

            Assert.True(TwoFactorRequirement.IsSatisfied(true, null));
            Assert.True(TwoFactorRequirement.IsSatisfied(false, passkey));
            Assert.False(TwoFactorRequirement.IsSatisfied(false, other));
            Assert.False(TwoFactorRequirement.IsSatisfied(false, new Dictionary<string, string>()));
            Assert.False(TwoFactorRequirement.IsSatisfied(false, null));
        }
    }
}
