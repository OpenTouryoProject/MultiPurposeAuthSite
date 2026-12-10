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
//* クラス名        ：StateTransitionLifetimeTests
//* クラス日本語名  ：RT-483 状態遷移・並行（device_code・auth_req_id の期限切れ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#483 の RT-483.10・.11）
//**********************************************************************************

using System;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-483.10・.11. **device_code・auth_req_id の期限切れ**（#483）。
    /// </summary>
    /// <remarks>
    /// **既定の寿命（600 秒）を待つのは現実的でない**ので、`RT-188.*` と同じく、
    /// `test.ps1 -Launch -ShortLifetimes` が寿命を 2 秒にして起動したときだけ測る（ケースを作る。Skip にはしない）。
    ///   `.\2_RunAllTests.ps1 -Launch -ShortLifetimes -Filter "FullyQualifiedName~LifetimeTests"`
    ///
    /// **クラス名に `LifetimeTests` を含むので、ふだんの通しからは外れる**（`test.ps1` の除外）。
    /// **CIBA の端末の登録は既定の利用者の行を書く**ので、CIBA のテストと同じコレクションに入れる。
    /// </remarks>
    [Collection(CibaTests.DeviceCollection)]
    public class StateTransitionLifetimeTests : TargetTestBase
    {
        /// <summary>寿命（test.ps1 -ShortLifetimes が設定する 2 秒）より長く待つ</summary>
        private static readonly TimeSpan Wait = TimeSpan.FromSeconds(4);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public StateTransitionLifetimeTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>測る対象 : -ShortLifetimes で起動したときだけ</summary>
        public static System.Collections.Generic.IEnumerable<object[]> ShortLifetimeTargets => LifetimeTests.ShortLifetimeTargets;

        /// <summary>RT-483.10 期限を過ぎた device_code は、expired_token を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(ShortLifetimeTargets))]
        public async Task RT48310_期限を過ぎたdevice_codeはexpired_token(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                await Flows.SkipIfGrantTypeNotSupportedAsync(
                    client, "urn:ietf:params:oauth:grant-type:device_code");

                TestReport r = this.Report("RT-483.10",
                    "**期限（`expires_in`）を過ぎた device_code でポーリングすると、トークンを出さず `expired_token` を返す**",
                    "**device_code は期限まで**（RFC 8628 §3.2 の `expires_in`）。"
                    + "**期限を過ぎたら、機器は `expired_token` を受けて、やり直す**（§3.5）。",
                    "RFC 8628 §3.2・§3.5 / #483");

                ClientRegistration reg = Flows.Registration(client, KnownClients.DeviceClient);

                r.Target("POST /token（grant_type=device_code。寿命 2 秒で起動し、" + Wait.TotalSeconds + " 秒待つ。client_name=" + KnownClients.DeviceClient + "）");

                r.Step("(1) 機器 : device_code を得る");

                JsonResponse start = await DeviceAuthorizationTests.StartAsync(client, reg.ClientId);
                string deviceCode = start.String("device_code");

                Assert.False(string.IsNullOrEmpty(deviceCode), "前提: device_code が返ること（" + start.ToString() + "）");

                r.Step("(2) 寿命より長く待ってから、ポーリングする");

                await Task.Delay(StateTransitionLifetimeTests.Wait);

                JsonResponse poll = await DeviceAuthorizationTests.PollAsync(client, reg.ClientId, deviceCode);

                StateTransitionLifetimeTests.VerifyExpired(r, poll);

                r.Done();
            }
        }

        /// <summary>RT-483.11 期限を過ぎた auth_req_id は、expired_token を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(ShortLifetimeTargets))]
        public async Task RT48311_期限を過ぎたauth_req_idはexpired_token(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, "urn:openid:params:grant-type:ciba");

                //  **プッシュ通知の送信箱が無いと、CIBA は測れない**（`EX-8.*` と同じ前提）。
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-483.11",
                    "**期限（`expires_in`）を過ぎた auth_req_id でポーリングすると、トークンを出さず `expired_token` を返す**",
                    "**auth_req_id は期限まで**（CIBA Core §7.3 の `expires_in`）。"
                    + "**期限を過ぎたら `expired_token` を返す**（§11）。",
                    "CIBA Core 1.0 §7.3・§11 / #483");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("POST /token（grant_type=ciba。寿命 2 秒で起動し、" + Wait.TotalSeconds + " 秒待つ。client_name=" + KnownClients.FapiCibaClient + "）");

                r.Step("(1) ユーザ : 認証デバイスを登録する");

                await CibaTests.RegisterDeviceAsync(r, client);

                r.Step("(2) クライアント : CIBA の認証リクエストを送る（ユーザは返答しない）");

                JsonResponse start = await CibaTests.StartAsync(client, reg, "rt483-11");
                string authReqId = start.String("auth_req_id");

                Assert.False(string.IsNullOrEmpty(authReqId), "前提: auth_req_id が返ること（" + start.ToString() + "）");

                r.Step("(3) 寿命より長く待ってから、ポーリングする");

                await Task.Delay(StateTransitionLifetimeTests.Wait);

                JsonResponse poll = await CibaTests.PollAsync(client, reg, authReqId);

                StateTransitionLifetimeTests.VerifyExpired(r, poll);

                r.Done();
            }
        }

        /// <summary>期限切れで断ったことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="poll">ポーリングの応答</param>
        private static void VerifyExpired(TestReport r, JsonResponse poll)
        {
            r.Verify("トークンを出さない", string.IsNullOrEmpty(poll.AccessToken),
                "access_token を返さない", string.IsNullOrEmpty(poll.AccessToken) ? "返さなかった" : "**返してしまった**");

            r.VerifyEqual("HTTP 400 ＋ expired_token", "400 expired_token",
                ((int)poll.StatusCode).ToString() + " " + (poll.Error ?? "（無し）"));
        }
    }
}
