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
//* クラス名        ：ThrowawayUser
//* クラス日本語名  ：テストのたびに作って消す利用者
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（サインアウトするテストを、共有のテスト利用者から外す。#559）
//*  2026/12/31  玄人 幸道         メアドのドメインを指定して作れるようにした（#639）
//**********************************************************************************

using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using Xunit;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// **テストのたびに、管理画面から作って消す利用者**（#559）。
    /// </summary>
    /// <remarks>
    /// **サインアウトは、利用者の SecurityStamp を変える**（写した認証 Cookie を、サーバの側で断るため。#559）。
    /// **SecurityStamp が変わると、同じ利用者のほかのセッションも、確かめの間隔（雛形 10 秒）のうちに終わる。**
    /// **E2E のクラスは並列に走り、ほとんどが共有のテスト利用者（`TestEnv.TestUserName`）でサインインする**ので、
    /// **サインインしてサインアウトするテストは、この利用者で回す**（共有の利用者でサインアウトすると、ほかのテストのセッションが切れる）。
    ///
    /// - **作るのは管理画面**（`UsersAdmin.CreateAsync`。パスワードは `TestUserPWD`、ロールは `User`）。
    ///   **管理画面を閉じた配備では Skip する**（`UsersAdmin.SkipIfLockedDownAsync`）
    /// - **`Client()` は、`SignInAsync()` の既定の利用者をこの利用者にした `IdPClient` を返す**
    ///   （`IdPClient.DefaultUserName`。ブラウザのテストは `UserName` を渡す）
    /// - **`DisposeAsync` で消す**（消せなくても例外にしない。名前は毎回違う）
    /// </remarks>
    public sealed class ThrowawayUser : IAsyncDisposable
    {
        /// <summary>作った対象のテスト</summary>
        private readonly TargetTestBase _test;

        /// <summary>対象（core / netfx）</summary>
        public string TargetKey { get; private set; }

        /// <summary>利用者名</summary>
        public string UserName { get; private set; }

        /// <summary>メアドのドメイン（既定は example.com）</summary>
        private readonly string _emailDomain;

        /// <summary>メアド</summary>
        public string Email { get { return this.UserName + "@" + this._emailDomain; } }

        /// <summary>コンストラクタ</summary>
        /// <param name="test">テスト</param>
        /// <param name="targetKey">対象</param>
        /// <param name="userName">利用者名</param>
        /// <param name="emailDomain">メアドのドメイン</param>
        private ThrowawayUser(TargetTestBase test, string targetKey, string userName, string emailDomain)
        {
            this._test = test;
            this.TargetKey = targetKey;
            this.UserName = userName;
            this._emailDomain = emailDomain;
        }

        /// <summary>管理画面から利用者を作る</summary>
        /// <param name="test">テスト</param>
        /// <param name="targetKey">対象</param>
        /// <param name="prefix">利用者名の接頭辞（どのテストが作ったかが分かるように）</param>
        /// <returns>ThrowawayUser</returns>
        public static Task<ThrowawayUser> CreateAsync(TargetTestBase test, string targetKey, string prefix)
        {
            return ThrowawayUser.CreateAsync(test, targetKey, prefix, "example.com");
        }

        /// <summary>管理画面から、メアドのドメインを指定して利用者を作る（#639）</summary>
        /// <param name="test">テスト</param>
        /// <param name="targetKey">対象</param>
        /// <param name="prefix">利用者名の接頭辞</param>
        /// <param name="emailDomain">メアドのドメイン</param>
        /// <returns>ThrowawayUser</returns>
        public static async Task<ThrowawayUser> CreateAsync(TargetTestBase test, string targetKey, string prefix, string emailDomain)
        {
            string userName = prefix + Guid.NewGuid().ToString("N").Substring(0, 8);

            using (IdPClient admin = test.ClientFor(targetKey))
            {
                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, userName, userName + "@" + emailDomain, "User");
                Assert.True(created.StatusCode == HttpStatusCode.Found || created.StatusCode == HttpStatusCode.Redirect,
                    "前提: 使い捨ての利用者を作れること（HTTP " + (int)created.StatusCode + "）");
            }

            return new ThrowawayUser(test, targetKey, userName, emailDomain);
        }

        /// <summary>この利用者を既定の利用者にした IdPClient を返す</summary>
        /// <returns>IdPClient</returns>
        public IdPClient Client()
        {
            IdPClient client = this._test.ClientFor(this.TargetKey);
            client.DefaultUserName = this.UserName;
            return client;
        }

        /// <summary>管理画面から消す</summary>
        /// <returns>ValueTask</returns>
        public async ValueTask DisposeAsync()
        {
            try
            {
                using (IdPClient admin = this._test.ClientFor(this.TargetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    await UsersAdmin.DeleteByUserNameAsync(admin, this.UserName);
                }
            }
            catch (Exception)
            {
                // **後片付けの失敗で、テストの結果を変えない**（名前は毎回違う）。
            }
        }
    }
}
