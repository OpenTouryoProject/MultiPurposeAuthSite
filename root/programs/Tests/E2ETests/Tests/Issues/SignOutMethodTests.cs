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
//* クラス名        ：SignOutMethodTests
//* クラス日本語名  ：RT-568 サインアウト（/Account/Logout）は、偽造防止のトークン付きの POST だけで受ける
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規（#568）
//**********************************************************************************

using System.Collections.Generic;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-568 サインアウト（`/Account/Logout`）は、偽造防止のトークン付きの POST だけで受ける。
    /// </summary>
    /// <remarks>
    /// **以前は GET でサインアウトしていた**（両版。共通のレイアウトのボタンも GET で遷移した）。
    /// #559 でサインアウトが SecurityStamp を変えるようにした後は、**ほかのサイトが利用者をこの URL へ遷移させるだけで、その利用者のすべての端末のセッションが終わった**（OWASP ASVS 5.0.0 3.5.3）。
    ///
    /// - GET は、サインアウトせずに確認の画面（POST の form）を出す
    /// - 偽造防止のトークンの無い POST では、サインアウトしない
    /// - **使い捨ての利用者で回す**（`ThrowawayUser`。サインアウトは SecurityStamp を変え、共有のテスト利用者のほかのセッションを切る）
    /// - **直す前は、GET でサインアウトしたので、(2) のセッションが残らない。**
    /// </remarks>
    public class SignOutMethodTests : TargetTestBase
    {
        /// <summary>/Account/Logout へ POST する form（action の末尾と method）</summary>
        private static readonly Regex LogoutForm = new Regex(
            "<form[^>]*action=\"[^\"]*/Account/Logout\"[^>]*method=\"post\"|<form[^>]*method=\"post\"[^>]*action=\"[^\"]*/Account/Logout\"",
            RegexOptions.IgnoreCase);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SignOutMethodTests(ITestOutputHelper output) : base(output) { }

        #region RT-568.1

        /// <summary>RT-568.1 GET とトークンの無い POST ではサインアウトせず、トークン付きの POST でサインアウトする</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT568_1_サインアウトはトークン付きのPOSTだけで受ける(string targetKey)
        {
            await using ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt568_");

            TestReport r = this.Report("RT-568.1",
                "/Account/Logout は、GET と偽造防止のトークンの無い POST ではサインアウトせず、トークン付きの POST でサインアウトする",
                "**状態を変える要求（サインアウト）を、安全なメソッド（GET）で受けない**。ほかのサイトが利用者を遷移させるだけで、その利用者のセッション（#559 の後はすべての端末）を終えられないこと。画面の Sign-out のボタンは、トークン付きの POST の form であること。",
                "OWASP ASVS 5.0.0 3.5.3 / #568");

            r.Target("GET・POST /Account/Logout（利用者 = 使い捨て）");

            using (IdPClient client = user.Client())
            {
                await client.SignInAsync();

                r.Step("(1) サインインした画面（/Manage/Index）の Sign-out のボタンを見る");

                HttpResponseMessage manage = await client.GetAsync("/Manage/Index");
                string manageHtml = await manage.Content.ReadAsStringAsync();
                bool hasForm = SignOutMethodTests.LogoutForm.IsMatch(manageHtml);

                r.Verify("Sign-out は /Account/Logout へ POST する form", hasForm,
                    "POST の form", hasForm ? "POST の form" : "**無い**");
                r.Verify("form に偽造防止のトークンが在る", !string.IsNullOrEmpty(Html.Antiforgery(manageHtml)),
                    "在る", string.IsNullOrEmpty(Html.Antiforgery(manageHtml)) ? "**無い**" : "在る");

                r.Step("(2) GET /Account/Logout（ほかのサイトが遷移させたときと同じ）");

                HttpResponseMessage get = await client.GetAsync("/Account/Logout");
                string getHtml = await get.Content.ReadAsStringAsync();

                r.VerifyEqual("確認の画面が返る（HTTP 200）", "200", ((int)get.StatusCode).ToString());
                r.Verify("確認の画面は /Account/Logout へ POST する form", SignOutMethodTests.LogoutForm.IsMatch(getHtml),
                    "POST の form", SignOutMethodTests.LogoutForm.IsMatch(getHtml) ? "POST の form" : "**無い**");

                bool aliveAfterGet = await client.IsSessionAliveAsync();
                r.Verify("GET の後も、サインインしたまま", aliveAfterGet,
                    "サインインしたまま", aliveAfterGet ? "サインインしたまま" : "**サインアウトした**");

                r.Step("(3) 偽造防止のトークンの無い POST /Account/Logout");

                HttpResponseMessage noToken = await client.PostFormAsync("/Account/Logout", new Dictionary<string, string>());
                r.Observe("トークンの無い POST の状態コード", ((int)noToken.StatusCode).ToString());

                bool aliveAfterNoToken = await client.IsSessionAliveAsync();
                r.Verify("トークンの無い POST の後も、サインインしたまま", aliveAfterNoToken,
                    "サインインしたまま", aliveAfterNoToken ? "サインインしたまま" : "**サインアウトした**");

                r.Step("(4) 確認の画面のトークンを付けて POST /Account/Logout");

                await client.SignOutAsync();

                bool aliveAfterPost = await client.IsSessionAliveAsync();
                r.Verify("トークン付きの POST でサインアウトする", !aliveAfterPost,
                    "サインアウトした", aliveAfterPost ? "**サインインしたまま**" : "サインアウトした");
            }

            r.Done();
        }

        #endregion
    }
}
