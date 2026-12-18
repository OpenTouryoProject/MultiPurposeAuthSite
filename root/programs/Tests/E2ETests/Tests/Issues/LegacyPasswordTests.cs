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
//* クラス名        ：LegacyPasswordTests
//* クラス日本語名  ：RT-575 古い形（$2$）のパスワードのハッシュでも、サインインできる
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規作成（#575）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-575 古い形（`$2$`）のパスワードのハッシュでも、サインインできる（#575）。
    /// </summary>
    /// <remarks>
    /// **#575 で、新しく作るパスワードのハッシュを PBKDF2（Open棟梁 の `GetPasswordHashV3`）にした。**
    /// **前に作った `$2$` のハッシュは照合に残し、通ったら今の形に置き換える**（ASP.NET Identity の `SuccessRehashNeeded`）。
    /// **ROPC は照合の結果を直に見ており、`SuccessRehashNeeded` を成功と見ていなかった**（`HasFlag(Success)`）。
    ///
    /// **E2E は利用者のハッシュを書けないので、サイトが、専用の利用者（`legacy_tanaka`）のサインインの度に、ハッシュを `$2$` に戻す**
    /// （`TestLegacyPassword`。IsDebug ＋ TestUserPWD のときだけ）。
    /// **置き換わったかは外から見えない**ので、単体テスト `PasswordHashTests` で測る（net10.0 の画面の経路だけ）。
    /// </remarks>
    public class LegacyPasswordTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public LegacyPasswordTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-575.1 古い形のハッシュでも、画面でサインインできる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT57501_古い形のハッシュでも画面でサインインできる(string targetKey)
        {
            using (IdPClient first = this.Client(targetKey))
            using (IdPClient second = this.Client(targetKey))
            {
                string name = TestEnv.LegacyPasswordUserName(targetKey);
                string password = first.Config.Get("TestUserPWD");

                TestReport r = this.Report("RT-575.1",
                    "古い形（`$2$`）のパスワードのハッシュでも、画面でサインインできる",
                    "**新しく作るハッシュを PBKDF2 にしても、前に作った `$2$` のハッシュの利用者が入れなくならない**こと。"
                    + "**照合に通ったら今の形に置き換える**（`SuccessRehashNeeded`）。**誤ったパスワードでは入れない。**",
                    "#575");

                r.Target("POST /Account/Login（利用者 " + name + "。サインインの度に、サイトがハッシュを `$2$` に戻す）");

                r.Step("(1) 誤ったパスワードでは入れない");

                bool wrong = await second.TrySignInAsync(name, password + "-wrong");

                r.Verify("誤ったパスワードでは入れない", !wrong, "入れない", wrong ? "**入れた**" : "入れなかった");

                r.Step("(2) 正しいパスワードで入れる（`$2$` の照合と、置き換えの経路）");

                bool signedIn = await first.TrySignInAsync(name, password);

                r.Verify("正しいパスワードで入れる", signedIn, "入れる", signedIn ? "入れた" : "**入れなかった**");

                r.Step("(3) もう一度入れる（サイトがまた `$2$` に戻した後）");

                bool again = await second.TrySignInAsync(name, password);

                r.Verify("もう一度入れる", again, "入れる", again ? "入れた" : "**入れなかった**");

                r.Done();
            }
        }

        /// <summary>RT-575.2 古い形のハッシュでも、/token のパスワードのグラントでトークンが出る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT57502_古い形のハッシュでもROPCでトークンが出る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                //  **ROPC は雛形の既定で無効**（#220）。有効な環境でだけ測る。
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, "password");

                string name = TestEnv.LegacyPasswordUserName(targetKey);
                string password = client.Config.Get("TestUserPWD");

                TestReport r = this.Report("RT-575.2",
                    "古い形（`$2$`）のパスワードのハッシュでも、`/token` の `grant_type=password` でトークンが出る",
                    "**この口は照合の結果を直に見ている**（`SignInManager` を通らない）。"
                    + "**`HasFlag(Success)` は `SuccessRehashNeeded` を含まない**ので、"
                    + "**古い形を「置き換えが要る」と返すようにすると、正しいパスワードでも断るところだった。**"
                    + "**誤ったパスワードは、今までどおり `invalid_grant`。**",
                    "RFC 6749 §4.3 / #575");

                r.Target("POST /token（grant_type=password。利用者 " + name + "。要求の度に、サイトがハッシュを `$2$` に戻す）");

                r.Step("(1) 画面で 1 回サインインして、利用者を作らせる");

                bool created = await client.TrySignInAsync(name, password);

                Assert.True(created, "前提: 利用者 " + name + " で画面からサインインできること");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Step("(2) 正しいパスワードで、access_token が出る（`$2$` の照合と、置き換えの経路）");

                JsonResponse ok = await LegacyPasswordTests.PasswordGrantAsync(client, reg, name, password);

                r.Verify("access_token が出る", !string.IsNullOrEmpty(ok.AccessToken),
                    "出る", string.IsNullOrEmpty(ok.AccessToken)
                        ? "**出ない（error=" + (ok.Error ?? "なし") + "）**" : "出た");

                r.Step("(3) もう一度、access_token が出る（サイトがまた `$2$` に戻した後）");

                JsonResponse again = await LegacyPasswordTests.PasswordGrantAsync(client, reg, name, password);

                r.Verify("もう一度 access_token が出る", !string.IsNullOrEmpty(again.AccessToken),
                    "出る", string.IsNullOrEmpty(again.AccessToken)
                        ? "**出ない（error=" + (again.Error ?? "なし") + "）**" : "出た");

                r.Step("(4) 誤ったパスワードは invalid_grant");

                JsonResponse wrong = await LegacyPasswordTests.PasswordGrantAsync(client, reg, name, password + "-wrong");

                r.VerifyEqual("誤ったパスワードは invalid_grant", "invalid_grant", wrong.Error);

                r.Done();
            }
        }

        /// <summary>/token の grant_type=password</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード</param>
        /// <returns>応答</returns>
        private static Task<JsonResponse> PasswordGrantAsync(
            IdPClient client, ClientRegistration reg, string userName, string password)
        {
            return client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "password" },
                { "username", userName },
                { "password", password },
                { "scope", "email" },
                { "client_id", reg.ClientId },
                { "client_secret", reg.ClientSecret }
            });
        }
    }
}
