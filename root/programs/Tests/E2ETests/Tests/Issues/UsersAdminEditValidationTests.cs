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
//* クラス名        ：UsersAdminEditValidationTests
//* クラス日本語名  ：RT-517 管理者の利用者の編集で、検証に失敗したら、エラーを付けて出し直す
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#517）
//**********************************************************************************

using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-517. **管理者の利用者の編集（`POST /UsersAdmin/Edit`）で、入力の検証に失敗したら、同じ画面を、入力した値と項目ごとのエラーを付けて出し直す**。
    /// </summary>
    /// <remarks>
    /// **以前は、エラーを足してから編集の画面へリダイレクトしていた**ので、エラーが捨てられ、
    /// 管理者には、更新されなかったことも、どの項目が悪かったかも分からなかった（両版。#517）。
    /// **作成の画面（`/UsersAdmin/Create`）は、以前から出し直していた。**
    /// </remarks>
    public class UsersAdminEditValidationTests : TargetTestBase
    {
        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UsersAdminEditValidationTests(ITestOutputHelper output) : base(output) { }

        #region RT-517.1

        /// <summary>RT-517.1 編集で検証に失敗したら、入力した値とエラーを付けて出し直し、利用者は変えない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT51701_編集の検証に失敗したらエラーを付けて出し直す(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                await admin.SignInAsAdministratorAsync();

                string name = "e2e_edit_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string email = name + "@example.com";
                string badName = name + new string('n', 65 - name.Length);
                string badEmail = name + new string('x', 257 - name.Length - "@example.com".Length) + "@example.com";

                TestReport r = this.Report("RT-517.1",
                    "**管理者の利用者の編集で、利用者名（65 文字）とメアド（257 文字）の検証に失敗すると、リダイレクトせずに、入力した値と、それぞれの欄のエラーを付けて出し直し、利用者は変えない。出し直した画面から、正しい値で更新できる**",
                    "**以前は、エラーを足してから編集の画面へリダイレクトしていた**ので、エラーが捨てられ、"
                    + "管理者には、更新されなかったことも、どの項目が悪かったかも分からなかった（両版。#517）。**作成の画面は、以前から出し直していた。**",
                    "#517");

                r.Target("POST /UsersAdmin/Edit/{id}（Name は 65 文字・Email は 257 文字）");

                await UsersAdmin.SkipIfLockedDownAsync(admin);

                try
                {
                    r.Step("(1) 利用者を作る");

                    HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, name, email, "User");

                    Assert.True(UsersAdminEditValidationTests.IsRedirect(created), "前提: 利用者を作れること");

                    string id = UsersAdmin.FindId(await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync(), name);
                    Assert.False(string.IsNullOrEmpty(id), "前提: 作った利用者の id を引けること");

                    r.Step("(2) 長すぎる利用者名とメアドで編集する");

                    HttpResponseMessage edited = await UsersAdmin.EditAsync(admin, id, badName, badEmail, "User");
                    string body = await edited.Content.ReadAsStringAsync();

                    r.VerifyEqual("HTTP 200（リダイレクトしない）", "200", ((int)edited.StatusCode).ToString());

                    r.Verify("Name の欄にエラーが出る", Html.HasFieldError(body, "Name"),
                        "出る", Html.HasFieldError(body, "Name") ? "出る" : "**出ない**");

                    r.Verify("Email の欄にエラーが出る", Html.HasFieldError(body, "Email"),
                        "出る", Html.HasFieldError(body, "Email") ? "出る" : "**出ない**");

                    r.Verify("Name の欄に、入力した値が残る", Html.FieldValue(body, "Name") == badName,
                        "入力した値", Html.FieldValue(body, "Name") == badName ? "入力した値" : "**違う**（" + (Html.FieldValue(body, "Name") ?? "（無し）") + "）");

                    r.Verify("Email の欄に、入力した値が残る", Html.FieldValue(body, "Email") == badEmail,
                        "入力した値", Html.FieldValue(body, "Email") == badEmail ? "入力した値" : "**違う**");

                    r.Step("(3) 利用者は変わっていない");

                    string list = await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();

                    r.VerifyEqual("利用者名は元のまま（id が引ける）", id, UsersAdmin.FindId(list, name) ?? "（無し）");
                    r.VerifyEqual("メアドは元のまま", email, UsersAdmin.FindEmail(list, name) ?? "（無し）");

                    r.Step("(4) 正しい値で更新できる");

                    string newEmail = name + "_ok@example.com";
                    HttpResponseMessage fixedEdit = await UsersAdmin.EditAsync(admin, id, name, newEmail, "User");
                    string location = fixedEdit.Headers.Location?.ToString() ?? "";

                    r.Verify("更新の成功（一覧へ EditSuccess）", location.Contains("EditSuccess"),
                        "EditSuccess", (int)fixedEdit.StatusCode + " " + location);

                    r.VerifyEqual("メアドが変わる", newEmail,
                        UsersAdmin.FindEmail(await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync(), name) ?? "（無し）");
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>リダイレクトか</summary>
        /// <param name="res">応答</param>
        /// <returns>リダイレクトなら true</returns>
        private static bool IsRedirect(HttpResponseMessage res)
        {
            return res.StatusCode == HttpStatusCode.Found
                || res.StatusCode == HttpStatusCode.Redirect
                || res.StatusCode == HttpStatusCode.SeeOther;
        }

        #endregion
    }
}
