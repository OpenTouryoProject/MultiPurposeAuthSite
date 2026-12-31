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
//* クラス名        ：CaseInsensitiveUserLookupTests
//* クラス日本語名  ：RT-645.1・.2 利用者名とメアドは、大文字小文字を区別せずに引く
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/01  玄人 幸道         新規（#645）
//**********************************************************************************

using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-645.1・.2 **利用者名とメアドは、大文字小文字を区別せずに引く**（#645）。
    /// </summary>
    /// <remarks>
    /// **以前は、net48 版だけ、利用者名・メアドを元の列とそのままの値で比べたので、Oracle のストアでは大文字小文字を区別した**
    /// （`CmnUserStore.FindByNameOnce`・`FindByEmailOnce`。net10.0 版は正規化した列で引き、`mem` と SQL Server（既定の照合順序）は区別しない。net48 版は PostgreSQL を使えない）。
    /// **引けない利用者を作りに行き、正規化した列の一意制約で落ちた**（`ORA-00001`。一括取り込みの `RT-640.1` で見つけた）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | `RT-645.1` | 登録と大文字小文字の違う利用者名でも、メアドでも、サインインの画面で入れる |
    /// | `RT-645.2` | 大文字小文字だけ違う利用者名・メアドでのサインアップは、使われている旨を出して作らない（エラーの画面にしない） |
    ///
    /// - **`mem` の通しでは、直す前も通る**（`mem` はもとから区別しない）。**Oracle のストアの net48 版で測る**（`14_TESTING.md`）
    /// </remarks>
    public class CaseInsensitiveUserLookupTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CaseInsensitiveUserLookupTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-645.1 大文字小文字の違う利用者名・メアドでもサインインできる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64501_大文字小文字の違う利用者名でもメアドでもサインインできる(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt645_"))
            {
                TestReport r = this.Report("RT-645.1",
                    "登録と大文字小文字の違う利用者名でも、メアドでも、サインインの画面で入れる",
                    "**利用者名・メアドは、大文字小文字を区別せずに引く**（#645。**以前は、net48 版の Oracle のストアでは区別し、入れなかった**）。"
                    + "**対照に、登録のとおりの利用者名でも入れる**",
                    "設計：CmnUserStore.FindByNameOnce・FindByEmailOnce（mem は #294 で区別しない） / #645");

                r.Target("使い捨ての利用者（管理画面で、小文字の利用者名・メアドで作る）");

                string password = this.ClientFor(targetKey).Config.Get("TestUserPWD");

                foreach (KeyValuePair<string, string> c in new[]
                {
                    new KeyValuePair<string, string>("登録のとおりの利用者名（対照）", user.UserName),
                    new KeyValuePair<string, string>("大文字にした利用者名", user.UserName.ToUpperInvariant()),
                    new KeyValuePair<string, string>("大文字にしたメアド", user.Email.ToUpperInvariant())
                })
                {
                    using (IdPClient client = this.ClientFor(targetKey))
                    {
                        bool signedIn = await client.TrySignInAsync(c.Value, password);

                        r.Verify(c.Key + " で入れる", signedIn, "入れる", signedIn ? "入れた" : "**入れない**");
                    }
                }

                r.Done();
            }
        }

        /// <summary>RT-645.2 大文字小文字だけ違う利用者名・メアドではサインアップできない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64502_大文字小文字だけ違う利用者名でもメアドでもサインアップできない(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt645_"))
            {
                TestReport r = this.Report("RT-645.2",
                    "大文字小文字だけ違う利用者名・メアドでのサインアップは、画面にエラーを出し、利用者を作らない",
                    "**既に在る利用者と、大文字小文字だけ違う利用者名・メアドは、同じものとして断る**（#645。"
                    + "**以前は、net48 版の Oracle のストアでは、既に在る利用者を見つけられずに作りに行き、正規化した列の一意制約で落ちてエラーの画面になった**）",
                    "設計：CmnUserStore.FindByNameOnce・FindByEmailOnce（mem は #294 で区別しない） / #645");

                r.Target("使い捨ての利用者（管理画面で、小文字の利用者名・メアドで作る。メアドは確認済み）");

                string otherName = "e2e_rt645_o" + System.Guid.NewGuid().ToString("N").Substring(0, 8);

                foreach (KeyValuePair<string, KeyValuePair<string, string>> c in new[]
                {
                    new KeyValuePair<string, KeyValuePair<string, string>>("大文字にした利用者名・別のメアド",
                        new KeyValuePair<string, string>(user.UserName.ToUpperInvariant(), otherName + "@example.com")),
                    new KeyValuePair<string, KeyValuePair<string, string>>("別の利用者名・大文字にしたメアド",
                        new KeyValuePair<string, string>(otherName, user.Email.ToUpperInvariant()))
                })
                {
                    using (IdPClient client = this.ClientFor(targetKey))
                    {
                        r.Step("サインアップ：" + c.Key);

                        HttpResponseMessage post = await CaseInsensitiveUserLookupTests.PostRegisterAsync(client, c.Value.Key, c.Value.Value);
                        string body = await post.Content.ReadAsStringAsync();

                        r.Verify(c.Key + "：サインアップの画面を出し直し、エラーを出す",
                            post.StatusCode == HttpStatusCode.OK && Html.HasField(body, "ConfirmPassword") && Html.HasValidationError(body),
                            "画面＋エラー", "HTTP " + (int)post.StatusCode + " " + (post.Headers.Location?.ToString() ?? "") + " / " + Html.Describe(body));
                    }
                }

                using (IdPClient admin = this.ClientFor(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    string index = await UsersAdmin.SkipIfLockedDownAsync(admin);

                    bool created = WebUtility.HtmlDecode(index).Contains(otherName);

                    r.Verify("別の利用者は作られない", !created, "居ない", created ? "**居る**" : "居ない");
                }

                r.Done();
            }
        }

        /// <summary>サインアップを送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="userName">利用者名</param>
        /// <param name="email">メアド</param>
        /// <returns>応答</returns>
        private static async Task<HttpResponseMessage> PostRegisterAsync(IdPClient client, string userName, string email)
        {
            HttpResponseMessage get = await client.GetAsync("/Account/Register");
            string formBody = await get.Content.ReadAsStringAsync();

            Skip.IfNot(get.StatusCode == HttpStatusCode.OK && Html.HasField(formBody, "ConfirmPassword"),
                "サインアップ画面が開きません（EnableSignupProcess を確認）。");

            string password = client.Config.Get("TestUserPWD");

            return await client.PostFormAsync("/Account/Register", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(formBody) },
                { "Name", userName },
                { "Email", email },
                { "Password", password },
                { "ConfirmPassword", password }
            });
        }
    }
}
