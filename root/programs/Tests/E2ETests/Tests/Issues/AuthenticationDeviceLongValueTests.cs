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
//* クラス名        ：AuthenticationDeviceLongValueTests
//* クラス日本語名  ：認証デバイスの受け口に長い値を送る回帰テスト（#522）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/12  玄人 幸道         新規作成（#522）
//**********************************************************************************

using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-522. **認証デバイスの受け口（`/SetDeviceToken`・`/ciba_result`）に長い値を送っても、ストアによらず 500 にしない**（#522）。
    /// </summary>
    /// <remarks>
    /// **`device_token` は、保存する列（`Users.DeviceToken`）の最も狭い方言の幅（Oracle・PostgreSQL の 2000 文字）を超えたら 400。**
    /// **`auth_req_id` は、列（`CibaData.AuthReqId`。800 文字）の幅を超えたら、引かずに「無い」（400）。**
    /// 以前は Oracle・PostgreSQL のストアだけ 500 になっていた。
    /// **既定の利用者の行（`DeviceToken`）を書く**ので、同じ行を書くテストと並べて走らせない。
    /// </remarks>
    [Collection(CibaTests.DeviceCollection)]
    public class AuthenticationDeviceLongValueTests : TargetTestBase
    {
        /// <summary>保存する列の幅（Oracle・PostgreSQL の `Users.DeviceToken`）</summary>
        private const int DeviceTokenWidth = 2000;

        /// <summary>引く列の幅（`CibaData.AuthReqId`）</summary>
        private const int AuthReqIdWidth = 800;

        /// <summary>とても長い値</summary>
        private const int VeryLong = 70000;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AuthenticationDeviceLongValueTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-522.1 長い device_token・auth_req_id を、ストアによらず 500 にせずに断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT52201_長いdevice_tokenとauth_req_idをストアによらず500にせずに断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-522.1",
                    "/SetDeviceToken・/ciba_result : 保存する列の幅（2000 文字）ちょうどの device_token は受け（200）、1 つ超える長さと 70000 文字は 400 で断る。列の幅（800 文字）ちょうど・1 つ超える長さ・70000 文字の auth_req_id は、無い要求として 400 で断る（500 にしない）",
                    "**ストアによらず、同じ要求に同じ結果を返す**（以前は Oracle・PostgreSQL のストアだけ、`device_token` の 2000 文字超と、Oracle の `auth_req_id` の 4000 文字超で 500 になっていた）。"
                    + "**`device_token` の上限は、最も狭い方言の列の幅**（SQL Server は max）。",
                    "#522");

                r.Target("認証デバイスのクライアントで取った利用者のトークン（既定の利用者の端末を登録する）");

                r.Step("(0) 前提：端末を登録する");

                (string AccessToken, string DeviceToken) device = await CibaTests.RegisterDeviceAsync(r, client);

                r.Step("(1) /SetDeviceToken に、列の幅ちょうど・1 つ超える長さ・70000 文字の device_token を送る");

                //  **途中で落ちても、登録した端末に戻す**（同じ行を書くテストの宛先を、書き換えたまま残さない）。
                try
                {
                    foreach (KeyValuePair<string, KeyValuePair<int, string>> value in new Dictionary<string, KeyValuePair<int, string>>()
                    {
                        { "列の幅ちょうど（2000 文字）", new KeyValuePair<int, string>(DeviceTokenWidth, "200") },
                        { "列の幅を 1 つ超える（2001 文字）", new KeyValuePair<int, string>(DeviceTokenWidth + 1, "400") },
                        { "70000 文字", new KeyValuePair<int, string>(VeryLong, "400") }
                    })
                    {
                        JsonResponse res = await client.SetDeviceTokenAsync(device.AccessToken, new string('d', value.Value.Key));

                        r.VerifyEqual("device_token が" + value.Key + " : HTTP " + value.Value.Value,
                            value.Value.Value, ((int)res.StatusCode).ToString());
                    }
                }
                finally
                {
                    r.Step("(2) 登録した端末に戻す");

                    JsonResponse restore = await client.SetDeviceTokenAsync(device.AccessToken, device.DeviceToken);

                    r.VerifyEqual("元の device_token に戻せる : HTTP 200", "200", ((int)restore.StatusCode).ToString());
                }

                r.Step("(3) /ciba_result に、列の幅ちょうど・1 つ超える長さ・70000 文字の auth_req_id を送る（どれも発行していない）");

                foreach (KeyValuePair<string, int> value in new Dictionary<string, int>()
                {
                    { "列の幅ちょうど（800 文字）", AuthReqIdWidth },
                    { "列の幅を 1 つ超える（801 文字）", AuthReqIdWidth + 1 },
                    { "70000 文字", VeryLong }
                })
                {
                    HttpResponseMessage res = await client.SendRawAsync(HttpMethod.Post, "/ciba_result",
                        new FormUrlEncodedContent(new Dictionary<string, string>()
                        {
                            { "auth_req_id", new string('q', value.Value) },
                            { "result", "false" }
                        }), "Bearer " + device.AccessToken);

                    r.VerifyEqual("auth_req_id が" + value.Key + " : 無い要求として HTTP 400（500 にしない）",
                        "400", ((int)res.StatusCode).ToString());
                }

                r.Done();
            }
        }
    }
}
