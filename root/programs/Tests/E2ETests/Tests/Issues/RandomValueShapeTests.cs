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
//* クラス名        ：RandomValueShapeTests
//* クラス日本語名  ：RT-541 request_uri・refresh_token・device_code を、160 ビットの乱数から作る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規（#541）
//**********************************************************************************

using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-541 `request_uri`・`refresh_token`・`device_code` を、160 ビットの暗号論的な乱数から作る（#541）。
    /// </summary>
    /// <remarks>
    /// **RFC 6749 §10.10 は、推測できる確率を 2^-128 以下にすることを MUST、2^-160 以下を SHOULD とする**
    /// （`request_uri` は RFC 9126 §2.2 がこれを指す）。
    /// **以前は `Guid.NewGuid()` 1 つ分（32 桁の 16 進。乱数は 122 ビット）だった。**
    /// **いまは 160 ビットを、小文字の base32 の 32 文字で表す**（`RandomToken`。大文字と小文字を区別しない照合の DB でも強さが落ちない）。
    ///
    /// **乱数の質は外から測れない**ので、**値の形（字母と長さ）で、作り方が変わったことを測る**。
    /// 符号化の正しさと、値が重ならないことは、単体テスト（`RandomTokenTests`）で測る。
    /// </remarks>
    public class RandomValueShapeTests : TargetTestBase
    {
        /// <summary>Device Authorization Grant の grant_type</summary>
        private const string DeviceGrantType = "urn:ietf:params:oauth:grant-type:device_code";

        /// <summary>160 ビットを表す、小文字の base32 の 32 文字</summary>
        private static readonly Regex Base32Of160Bits = new Regex("^[a-z2-7]{32}$");

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public RandomValueShapeTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-541.1 request_uri・refresh_token・device_code が、160 ビットの base32 の形</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT5411_参照の値は160ビットのbase32(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, DeviceGrantType);
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, "refresh_token");

                TestReport r = this.Report("RT-541.1",
                    "**PAR・`/ros` の `request_uri`、`refresh_token`、`device_code` が、160 ビットを表す小文字の base32（32 文字）である**",
                    "**推測できる確率を 2^-128 以下（MUST）、できれば 2^-160 以下（SHOULD）にする**（RFC 6749 §10.10。`request_uri` は RFC 9126 §2.2）。"
                    + "**以前は `Guid.NewGuid()` 1 つ分（32 桁の 16 進。乱数は 122 ビット）で、MUST に届かなかった。**"
                    + "乱数の質は外から測れないので、値の形で作り方を確かめる。",
                    "RFC 6749 §10.10 / RFC 9126 §2.2 / #541");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);
                ClientRegistration fapi2 = Flows.Registration(client, KnownClients.Fapi2Client);

                r.Target("POST /par・/ros・/device_authz・/token（client_name=" + KnownClients.TestClient
                    + "、/ros は " + KnownClients.Fapi2Client + "）");

                r.Step("(1) PAR に預ける（client_secret で認証）");

                JsonResponse pushed = await client.PostJsonAsync("/par", new Dictionary<string, string>()
                {
                    { "response_type", "code" },
                    { "client_id", reg.ClientId },
                    { "client_secret", reg.ClientSecret },
                    { "scope", "openid" },
                    { "redirect_uri", reg.RedirectUri },
                    { "state", "state-rt5411" },
                    { "nonce", "nonce-rt5411" }
                });

                RandomValueShapeTests.VerifyRequestUri(r, "PAR", pushed.IsJson ? pushed.String("request_uri") : null,
                    pushed.ToString());

                r.Step("(2) /ros に預ける（署名した Request Object）");

                string signed = await RequestObjectBuilder.CreateFapiAsync(client, fapi2.ClientId, new Dictionary<string, object>()
                {
                    { "response_type", "code" },
                    { "scope", "openid" },
                    { "redirect_uri", fapi2.RedirectUri },
                    { "state", "state-rt5411" },
                    { "nonce", "nonce-rt5411" }
                });

                string rosUri = await RequestObjectBuilder.RegisterAsync(client, signed);

                RandomValueShapeTests.VerifyRequestUri(r, "/ros", rosUri, "/ros が request_uri を返さなかった");

                r.Step("(3) 機器 : POST /device_authz");

                JsonResponse start = await client.DeviceAuthorizationAsync(new Dictionary<string, string>()
                {
                    { "client_id", reg.ClientId },
                    { "client_secret", reg.ClientSecret },
                    { "scope", "profile email" }
                });

                string deviceCode = start.String("device_code");
                string userCode = start.String("user_code");

                Assert.False(string.IsNullOrEmpty(deviceCode) || string.IsNullOrEmpty(userCode),
                    "前提: device_code と user_code が発行されること（" + start.ToString() + "）");

                RandomValueShapeTests.VerifyShape(r, "device_code", deviceCode);

                r.Step("(4) 利用者が許可し、機器が grant_type=device_code でトークンを取る（refresh_token）");

                Assert.True(await client.SubmitDeviceUserCodeAsync(userCode, true), "前提: 検証画面が承認を受け付けること");

                JsonResponse token = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", DeviceGrantType },
                    { "device_code", deviceCode },
                    { "client_id", reg.ClientId },
                    { "client_secret", reg.ClientSecret }
                });

                Assert.False(string.IsNullOrEmpty(token.RefreshToken),
                    "前提: refresh_token が返ること（" + token.ToString() + "）");

                RandomValueShapeTests.VerifyShape(r, "refresh_token", token.RefreshToken);

                r.Step("(5) その refresh_token で更新する（出し直した refresh_token）");

                JsonResponse refreshed = await Flows.RefreshAsync(client, reg, token.RefreshToken);

                Assert.False(string.IsNullOrEmpty(refreshed.AccessToken),
                    "前提: 更新で access_token が返ること（" + refreshed.ToString() + "）");

                //  **入れ替えない登録では、同じ refresh_token が返るか、返らない**（RFC 6749 §6）。返ったときだけ形を見る。
                if (!string.IsNullOrEmpty(refreshed.RefreshToken))
                {
                    RandomValueShapeTests.VerifyShape(r, "更新の refresh_token", refreshed.RefreshToken);
                }

                r.Done();
            }
        }

        /// <summary>request_uri の最後の `:` の後ろの値の形を確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="where">口</param>
        /// <param name="requestUri">request_uri</param>
        /// <param name="detail">返らなかったときの手掛かり</param>
        /// <remarks>
        /// **接頭辞は決まっていない**（RFC 9126 §2.2 の `urn:ietf:params:oauth:request_uri:` は例。この認可サーバは `urn:oauth:request:`）。
        /// **乱数の部分は、最後の `:` の後ろ**なので、そこの形を確かめ、接頭辞は観測にする。
        /// </remarks>
        private static void VerifyRequestUri(TestReport r, string where, string requestUri, string detail)
        {
            Assert.False(string.IsNullOrEmpty(requestUri), "前提: " + where + " が request_uri を返すこと（" + detail + "）");

            int last = requestUri.LastIndexOf(':');

            r.Observe(where + " : request_uri の接頭辞", requestUri.Substring(0, last + 1),
                "RFC 9126 §2.2 は接頭辞を決めていない（`urn:ietf:params:oauth:request_uri:` は例）。");

            RandomValueShapeTests.VerifyShape(r, where + " の request_uri の最後の `:` の後ろ", requestUri.Substring(last + 1));
        }

        /// <summary>値が、160 ビットを表す小文字の base32 の 32 文字かを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="what">値の名前</param>
        /// <param name="value">値</param>
        private static void VerifyShape(TestReport r, string what, string value)
        {
            //  **値そのものは報告に書かない**（引き換えに使える値なので、長さと字母の判定だけを書く）。
            bool ok = RandomValueShapeTests.Base32Of160Bits.IsMatch(value ?? "");

            r.Verify(what + " : 小文字の base32 の 32 文字（160 ビット）", ok,
                "[a-z2-7]{32}",
                ok ? "[a-z2-7]{32}" : "**違う形**（" + (value ?? "").Length + " 文字・"
                    + (Regex.IsMatch(value ?? "", "^[0-9a-f]+$") ? "16 進" : "そのほか") + "）");
        }
    }
}
