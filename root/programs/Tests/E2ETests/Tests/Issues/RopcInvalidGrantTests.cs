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
//* クラス名        ：RopcInvalidGrantTests
//* クラス日本語名  ：RT-443 ROPC で資格情報が通らないときは invalid_grant を返す
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/29  玄人 幸道         新規（#443）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-443. **ROPC（`grant_type=password`）で、利用者の資格情報が通らないときは `invalid_grant` を返す**（RFC 6749 §5.2・§4.3.3）。
    /// </summary>
    /// <remarks>
    /// **以前は `access_denied` を返していた。** `access_denied` は認可エンドポイントの応答の値（RFC 6749 §4.1.2.1）で、
    /// **トークン エンドポイントのエラー（§5.2）の一覧に無い。** 利用者の資格情報が無効なのは `invalid_grant` に当たる。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-443.1`** | **パスワードが違う・利用者が居ない、のどちらも `400` ＋ `invalid_grant`。`error_description` も同じ**（区別させない。`TC-4.2`） |
    ///
    /// **ロックアウト中の応答は `RT-305.8` で測る**（使い捨ての利用者を断るため、待ち時間が要る）。
    /// **クライアント認証の失敗は `invalid_client` のまま**（§5.2。`RT-196.*`）。
    /// **ROPC は雛形の既定で無効**（#220）なので、有効な環境でだけ測る。
    /// </remarks>
    public class RopcInvalidGrantTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public RopcInvalidGrantTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-443.1 ROPC で資格情報が通らないときは invalid_grant</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT44301_ROPCで資格情報が通らないときはinvalid_grant(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, "password");

                TestReport r = this.Report("RT-443.1",
                    "ROPC で、パスワードが違う・利用者が居ないときは、どちらも 400 と invalid_grant を返し、error_description も同じ",
                    "**利用者の資格情報が無効なときのトークン エンドポイントのエラーは invalid_grant**（§5.2 の一覧に access_denied は無い）。"
                    + "**以前は access_denied を返していた。** "
                    + "**「パスワードが違う」と「利用者が居ない」を応答で区別させない性質は保つ**（`TC-4.2`）。",
                    "RFC 6749 §5.2（invalid_grant）/ §4.3.3 / #443");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("POST /token（grant_type=password。client_name=" + KnownClients.MvcSample
                    + "。クライアント認証は正しい秘密で通す）");

                r.Step("(1) 実在する利用者 ＋ 誤ったパスワード");

                JsonResponse wrongPassword = await RopcInvalidGrantTests.PasswordGrantAsync(
                    client, reg, TestEnv.TestUserName(targetKey), "WRONG-PASSWORD-RT-443");

                RopcInvalidGrantTests.VerifyInvalidGrant(r, "誤ったパスワード", wrongPassword);

                r.Step("(2) 存在しない利用者");

                JsonResponse unknownUser = await RopcInvalidGrantTests.PasswordGrantAsync(
                    client, reg, "no-such-user-rt443@example.com", "WRONG-PASSWORD-RT-443");

                RopcInvalidGrantTests.VerifyInvalidGrant(r, "存在しない利用者", unknownUser);

                r.Step("(3) 2 つの応答を区別できない");

                r.VerifyEqual("error_description が同じ",
                    wrongPassword.ErrorDescription ?? "（無い）", unknownUser.ErrorDescription ?? "（無い）");

                r.Done();
            }
        }

        #region 補助

        /// <summary>トークンを出さず、400 と invalid_grant を返したことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">場合の名前</param>
        /// <param name="res">応答</param>
        private static void VerifyInvalidGrant(TestReport r, string label, JsonResponse res)
        {
            r.Verify(label + " : access_token を返さない",
                string.IsNullOrEmpty(res.AccessToken),
                "返さない", string.IsNullOrEmpty(res.AccessToken) ? "返さなかった" : "**返してしまった**");

            r.VerifyEqual(label + " : HTTP 400", "400", ((int)res.StatusCode).ToString());
            r.VerifyEqual(label + " : invalid_grant", "invalid_grant", res.Error ?? "（無し）");
        }

        /// <summary>grant_type=password の要求を送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント登録</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード（出力しないこと）</param>
        /// <returns>JsonResponse</returns>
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

        #endregion
    }
}
