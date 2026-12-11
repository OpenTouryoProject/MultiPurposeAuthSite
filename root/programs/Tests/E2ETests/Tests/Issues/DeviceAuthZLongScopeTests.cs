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
//* クラス名        ：DeviceAuthZLongScopeTests
//* クラス日本語名  ：長い scope のデバイス認可の要求の回帰テスト（#521）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規（#521）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-521. **長い scope のデバイス認可の要求（`/device_authz`）でも、500 にしない**（#521）。
    /// </summary>
    /// <remarks>
    /// **保管する要求の内容（`DeviceAuthZData.TempData`。3 方言とも 256 文字）には、発行する scope だけを入れる。**
    /// 以前は要求の scope をそのまま入れていたので、長い scope で列の幅を超え、DB のストアで 500 になっていた。
    /// **発行する scope は変わらない**（認可コードを作るときも、同じ絞り込みを通る）。
    /// </remarks>
    public class DeviceAuthZLongScopeTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public DeviceAuthZLongScopeTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-521.1 長い scope のデバイス認可の要求を受け、承認すると、発行できる scope のトークンが出る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT52101_長いscopeのデバイス認可を受け発行できるscopeのトークンが出る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-521.1",
                    "/device_authz : openid email に知らない scope を並べて、そのまま保管すれば列の幅（256 文字）を超える長さ・70000 文字にした scope を、500 にせずに受け（200 と device_code）、利用者が承認すると、発行できる scope（openid email）のトークンが出る。知らない scope はトークンに入らない",
                    "**保管する要求の内容には、発行する scope だけを入れる**（知らない scope は発行しないので、保管する意味が無い）。"
                    + "**以前は要求の scope をそのまま `DeviceAuthZData.TempData`（3 方言とも 256 文字）に入れ、DB のストアで 500 になっていた。**"
                    + "**発行する scope は変わらない**ことを、承認してトークンを取るところまで見る。"
                    + "**絞った後は列に収まるので、列の幅の境目（絞っても超えるときの invalid_request）は測らない**（単体テスト `DeviceAuthZTempDataTests`）。",
                    "#521 / RFC 8628 §3.1・§3.2 / RFC 6749 §3.3");

                ClientRegistration reg = Flows.Registration(client, KnownClients.DeviceClient);

                //  **実行ごとに違う印**（知らない scope がトークンに入らないことを、この印で見る）。
                string marker = "e2e521" + Guid.NewGuid().ToString("N").Substring(0, 8);

                r.Target("client_name=" + KnownClients.DeviceClient + "（client_secret なし）/ 承認するユーザ = "
                    + TestEnv.TestUserName(targetKey) + " / 知らない scope の印=" + marker);

                string deviceCode = null;
                string userCode = null;
                int step = 1;

                //  **そのまま保管すれば列の幅を 1 つ超える長さ**（client_id と組の JSON で 257 文字）と、70000 文字（絞った後は列に収まる）。
                int fixedPart = "{\"client_id\":\"\",\"scope\":\"\"}".Length + reg.ClientId.Length;

                foreach (KeyValuePair<string, int> length in new Dictionary<string, int>()
                {
                    { "そのまま保管すれば列の幅を 1 つ超える長さ", 257 - fixedPart },
                    { "70000 文字", 70000 }
                })
                {
                    r.Step("(" + step++ + ") scope が" + length.Key + "（" + length.Value + " 文字。openid email ＋ 知らない scope）で、POST /device_authz");

                    string scope = DeviceAuthZLongScopeTests.LongScope(marker, length.Value);

                    JsonResponse start = await client.DeviceAuthorizationAsync(new Dictionary<string, string>()
                    {
                        { "client_id", reg.ClientId },
                        { "scope", scope }
                    });

                    r.VerifyEqual("200 を返す（500 にしない）", "200", ((int)start.StatusCode).ToString());

                    r.Verify("device_code と user_code が出る",
                        !string.IsNullOrEmpty(start.String("device_code")) && !string.IsNullOrEmpty(start.String("user_code")),
                        "出る", "error=" + (start.Error ?? "なし"));

                    if (deviceCode == null)
                    {
                        deviceCode = start.String("device_code");
                        userCode = start.String("user_code");
                    }
                }

                r.Step("(" + step++ + ") 1 つ目の要求を利用者が承認し、機器がトークンを取る");

                bool accepted = !string.IsNullOrEmpty(userCode)
                    && await client.SubmitDeviceUserCodeAsync(userCode, true);

                r.Verify("検証画面が承認を受け付ける", accepted,
                    "受け付ける", accepted ? "受け付けた" : "**受け付けなかった**");

                JsonResponse token = string.IsNullOrEmpty(deviceCode)
                    ? null : await DeviceAuthorizationTests.PollAsync(client, reg.ClientId, deviceCode);

                r.Verify("access_token が返る", token != null && !string.IsNullOrEmpty(token.AccessToken),
                    "access_token あり",
                    token == null ? "要求していない" : (token.AccessToken == null
                        ? "**なし**（error=" + (token.Error ?? "なし") + "）" : "あり（値は伏せる）"));

                if (token != null && !string.IsNullOrEmpty(token.AccessToken))
                {
                    string payload = Jwt.Payload(token.AccessToken).GetRawText();

                    r.Verify("access_token に知らない scope が入らない", !payload.Contains(marker),
                        "入らない", payload.Contains(marker) ? "**入った**" : "入らない");

                    //  **openid と email が出たこと**は、/userinfo が email を返すことで見る
                    //    （/userinfo は openid の無いトークンを断り、email は email の scope で出る）。
                    JsonResponse userinfo = await client.UserInfoAsync(token.AccessToken);

                    r.VerifyEqual("発行できる scope（openid email）が出る（/userinfo の email）",
                        TestEnv.TestUserEmail(targetKey), userinfo.String("email") ?? "（無し）");
                }

                r.Done();
            }
        }

        #region 部品

        /// <summary>openid email に知らない scope を並べて、ちょうどの長さにする</summary>
        /// <param name="marker">知らない scope の印</param>
        /// <param name="length">長さ</param>
        /// <returns>scope</returns>
        private static string LongScope(string marker, int length)
        {
            StringBuilder sb = new StringBuilder("openid email");

            for (int i = 0; sb.Length < length; i++)
            {
                string token = " " + marker + "-" + i.ToString("D5");
                int rest = length - sb.Length;

                if (token.Length <= rest)
                {
                    sb.Append(token);
                }
                else if (rest >= 2)
                {
                    sb.Append(" ").Append(new string('z', rest - 1));
                }
                else
                {
                    sb.Append("z");
                }
            }

            return sb.ToString();
        }

        #endregion
    }
}
