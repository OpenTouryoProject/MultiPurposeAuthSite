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
//* クラス名        ：StsOnlySignInTests
//* クラス日本語名  ：RT-594 STS 専用モードでサインインできる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/20  玄人 幸道         新規（#594）
//**********************************************************************************

using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Container;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-594. STS 専用モード（`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` が
    /// 3 つとも false）の配備で、サインインできること（#594）。
    /// </summary>
    /// <remarks>
    /// | ID | 内容 |
    /// |---|---|
    /// | **`RT-594.1`** | **STS 専用モードの上流コンテナで、管理者（`AdministratorUID`）のメアドでも利用者名でもサインインでき、サインインの画面へ戻されない。誤ったパスワードでは入れない** |
    ///
    /// - **以前は、メアドでは 500**（STS 専用モードの `FindByEmail` が `StopUserStoreException` を投げた）、
    ///   **利用者名ではサインインの失敗**（STS 専用モードの `FindByName` が、入力を `AdministratorUID` のメアドとしか比べなかった）だった。
    ///   **#151 でサインインの画面が `@` を含む入力をメアドとして引くようにしてから、誰もサインインできなかった**
    /// - **利用者の引き方は、雛形の「テスト用のコード」**（`CmnUserStore` が管理者を返す）。**サインインできるのは管理者だけ**
    /// - **相手は `container/E2E` の `stsonly`（net10.0 版だけ）。** net48 版は E2E では測っていない（#594 で手で確かめた）
    /// </remarks>
    public class StsOnlySignInTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public StsOnlySignInTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-594.1

        /// <summary>RT-594.1 STS 専用モードで、メアドでも利用者名でもサインインできる</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT59401_STS専用モードでメアドでも利用者名でもサインインできる()
        {
            using (IdPClient byEmail = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient byName = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            using (IdPClient wrong = ContainerTargets.Client(ContainerTargets.StsOnlyKey))
            {
                TestReport r = this.Report("RT-594.1",
                    "**STS 専用モードの配備で、管理者のメアドでも利用者名でもサインインでき、誤ったパスワードでは入れない**",
                    "**STS 専用モードの利用者の引き方（`FindById`・`FindByName`・`FindByEmail`）が、同じ利用者を返す。**"
                    + "**以前は、メアドでは 500（`FindByEmail` が例外を投げた）、利用者名ではサインインの失敗（`FindByName` がメアドとしか比べなかった）で、誰もサインインできなかった**",
                    "#594 / #151");

                r.Target(byEmail.Target.DisplayName + "（" + byEmail.Target.BaseUrl + "）");

                foreach (string key in new string[] {
                    "EnableSignupProcess", "EnableEditingOfUserAttribute", "EnableAdministrationOfUsersAndRoles" })
                {
                    Assert.True(string.Equals(byEmail.Config.Get(key), "false", StringComparison.OrdinalIgnoreCase),
                        "前提: " + key + " が false であること（STS 専用モード。container/E2E/docker-compose.yml の stsonly）");
                }

                string email = byEmail.Config.Get("AdministratorUID") ?? "";
                string password = byEmail.Config.Get("AdministratorPWD");
                int at = email.IndexOf('@');

                Assert.True(0 < at, "前提: AdministratorUID がメアドの形であること");

                string userName = email.Substring(0, at);

                r.Step("(1) 管理者のメアド（`AdministratorUID`）でサインインする（値は出さない）");

                bool emailSignedIn = await byEmail.TrySignInAsync(email, password);

                r.Verify("メアドでサインインできる", emailSignedIn,
                    "できる", emailSignedIn ? "できた" : "**できなかった**");

                bool emailKept = emailSignedIn && await StsOnlySignInTests.IsNotSentToSignInAsync(byEmail);

                r.Verify("サインインの後、保護された画面でサインインの画面へ戻されない", emailKept,
                    "戻されない", emailKept ? "戻されない" : "**戻された（サインインしていない）**");

                r.Step("(2) 管理者の利用者名（`AdministratorUID` の `@` の前）でサインインする");

                bool nameSignedIn = await byName.TrySignInAsync(userName, password);

                r.Verify("利用者名でサインインできる", nameSignedIn,
                    "できる", nameSignedIn ? "できた" : "**できなかった**");

                bool nameKept = nameSignedIn && await StsOnlySignInTests.IsNotSentToSignInAsync(byName);

                r.Verify("サインインの後、保護された画面でサインインの画面へ戻されない", nameKept,
                    "戻されない", nameKept ? "戻されない" : "**戻された（サインインしていない）**");

                r.Step("(3) 対照：メアドと誤ったパスワードでは入れない");

                bool wrongSignedIn = await wrong.TrySignInAsync(email, "Wrong_" + Guid.NewGuid().ToString("N"));

                r.Verify("誤ったパスワードではサインインできない", !wrongSignedIn,
                    "できない", wrongSignedIn ? "**できた**" : "できない");

                r.Done();
            }
        }

        #endregion

        /// <summary>保護された画面（`/Manage/Index`）で、サインインの画面へ戻されないか</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>戻されなければ true</returns>
        /// <remarks>
        /// **STS 専用モードでは、属性の編集（`EnableEditingOfUserAttribute`）を閉じているので、画面はエラーになる。**
        /// **サインインしていなければ、サインインの画面へのリダイレクトになる**ので、それで見分ける。
        /// </remarks>
        private static async Task<bool> IsNotSentToSignInAsync(IdPClient client)
        {
            HttpResponseMessage res = await client.GetAsync("/Manage/Index");

            if (res.StatusCode == HttpStatusCode.Found
                || res.StatusCode == HttpStatusCode.Redirect
                || res.StatusCode == HttpStatusCode.SeeOther)
            {
                string location = res.Headers.Location == null ? "" : res.Headers.Location.ToString();

                return location.IndexOf("/Account/Login", StringComparison.OrdinalIgnoreCase) < 0;
            }

            return true;
        }
    }
}
