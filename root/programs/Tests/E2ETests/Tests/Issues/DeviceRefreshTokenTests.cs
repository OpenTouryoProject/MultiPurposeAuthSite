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
//* クラス名        ：DeviceRefreshTokenTests
//* クラス日本語名  ：RT-634 device の登録の refresh_token
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/30  玄人 幸道         新規（#634）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-634. device の登録（RFC 8628）にも refresh_token を出し、秘密を持たない登録は client_id だけで更新でき、DPoP の証明を添えれば鍵に縛られる（#634）。
    /// </summary>
    public class DeviceRefreshTokenTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public DeviceRefreshTokenTests(ITestOutputHelper output) : base(output) { }

        /// <summary>device_code のグラントの種別</summary>
        private const string DeviceCodeGrantType = "urn:ietf:params:oauth:grant-type:device_code";

        /// <summary>device の流れで device_code を得て、利用者として承認する</summary>
        /// <param name="client">IdPClient（サインイン済み）</param>
        /// <param name="clientId">client_id</param>
        /// <returns>device_code</returns>
        private static async Task<string> ApprovedDeviceCodeAsync(IdPClient client, string clientId)
        {
            JsonResponse start = await DeviceAuthorizationTests.StartAsync(client, clientId);
            string deviceCode = start.String("device_code");
            string userCode = start.String("user_code");

            Assert.False(string.IsNullOrEmpty(deviceCode) || string.IsNullOrEmpty(userCode),
                "前提: device_code と user_code が発行されること");
            Assert.True(await client.SubmitDeviceUserCodeAsync(userCode, true), "前提: 検証画面が承認を受け付けること");

            return deviceCode;
        }

        /// <summary>この配備が refresh_token を出さない設定なら、Skip にする</summary>
        /// <param name="client">IdPClient</param>
        private static void SkipIfRefreshTokenDisabled(IdPClient client)
        {
            Skip.If(client.Config.Get("EnableRefreshToken") == "false",
                "この配備は refresh_token を返していません（EnableRefreshToken）。");
        }

        /// <summary>RT-634.1 device の流れで refresh_token を受け取り、client_id だけで更新でき、入れ替わる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63401_deviceの登録はrefresh_tokenで更新できる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-634.1",
                    "**device の登録（秘密を持たない）は、device の流れで refresh_token を受け取り、`client_id` だけで更新できる。refresh_token は入れ替わり、使用済みのものは `invalid_grant` で断る**",
                    "**以前は refresh_token の経路が normal の登録だけで、device の登録には出さなかった**（渡さない理由の記録は無く、#224 で表に移す前の扱いを引き継いでいた）。"
                    + "**RFC 8628 §3.5 は、トークンの応答を RFC 6749 §5.1 のとおりとし、refresh_token を任意とする。** "
                    + "**公開クライアントの refresh_token は、入れ替えで守る**（RFC 9700 §4.14.2。#188）。",
                    "RFC 8628 §3.5 / RFC 6749 §6 / RFC 9700 §4.14.2 / #634");

                ClientRegistration reg = Flows.Registration(client, KnownClients.DeviceClient);

                r.Target("POST /device_authz・POST /token（client_name=" + KnownClients.DeviceClient + "。device。client_secret を持たない）");

                DeviceRefreshTokenTests.SkipIfRefreshTokenDisabled(client);

                r.Step("(1) device の流れでトークンを受け取る");

                string deviceCode = await DeviceRefreshTokenTests.ApprovedDeviceCodeAsync(client, reg.ClientId);

                JsonResponse token = await DeviceAuthorizationTests.PollAsync(client, reg.ClientId, deviceCode);

                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: access_token が返ること（" + token.ToString() + "）");

                string first = token.RefreshToken;

                r.Verify("refresh_token が返る", !string.IsNullOrEmpty(first),
                    "あり", string.IsNullOrEmpty(first) ? "**なし**" : "あり（値は伏せる）");

                r.Step("(2) client_id だけ（秘密も証明も無し）で更新する");

                JsonResponse refreshed = await PublicClientRefreshTokenTests.RefreshAsync(client, reg.ClientId, first ?? "", null);

                r.VerifyEqual("更新 : HTTP 200", "200", ((int)refreshed.StatusCode).ToString());
                r.Verify("更新 : access_token が出る", !string.IsNullOrEmpty(refreshed.AccessToken),
                    "出る", !string.IsNullOrEmpty(refreshed.AccessToken) ? "出た"
                        : "**error=" + (refreshed.Error ?? "なし") + "（" + (refreshed.String("error_description") ?? "") + "）**");

                string second = refreshed.RefreshToken;

                r.Verify("更新 : refresh_token は入れ替わる（新しい値が返る）",
                    !string.IsNullOrEmpty(second) && second != first,
                    "新しい値", string.IsNullOrEmpty(second) ? "**返らない**" : (second != first ? "新しい値" : "**同じ値**"));

                r.Step("(3) 使用済みの（入れ替える前の）refresh_token を、もう一度出す");

                JsonResponse reused = await PublicClientRefreshTokenTests.RefreshAsync(client, reg.ClientId, first ?? "", null);

                r.VerifyEqual("再利用 : invalid_grant", "invalid_grant", reused.Error ?? "（無い）");

                r.Done();
            }
        }

        /// <summary>RT-634.2 device の流れで DPoP の証明を添えて受け取った refresh_token は、その鍵に縛られる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63402_deviceの流れのrefresh_tokenはDPoPの鍵に縛られる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-634.2",
                    "**device の登録（秘密を持たない）が、device_code の引き換えに DPoP の証明を添えて受け取った refresh_token は、その鍵に縛られる。証明なし・別の鍵の証明の更新は `invalid_grant` で断り、同じ鍵の証明なら更新できる**",
                    "**RFC 9449 §5 は、公開クライアントの refresh_token を、DPoP の鍵に縛ることを求める。** "
                    + "**device_code の引き換えは、認可コードとは別の箇所で refresh_token を作る**（`CmnEndpoints.Token.cs`。#311 の段階 4）ので、device の流れでも測る。"
                    + "**以前は device の登録に refresh_token を出さなかった**ので、測れなかった（#634）。",
                    "RFC 9449 §5 / RFC 9700 §4.14.2 / #634");

                ClientRegistration reg = Flows.Registration(client, KnownClients.DeviceClient);

                DeviceRefreshTokenTests.SkipIfRefreshTokenDisabled(client);

                string tokenEndpoint = await PublicClientRefreshTokenTests.TokenEndpointAsync(client);

                r.Target("POST /token（device_code・refresh_token。client_name=" + KnownClients.DeviceClient + "。client_id だけ。DPoP）");

                r.Step("(1) device の流れで承認し、EC の鍵の DPoP の証明を添えて device_code を引き換える");

                string deviceCode = await DeviceRefreshTokenTests.ApprovedDeviceCodeAsync(client, reg.ClientId);

                JsonResponse token = await PublicClientRefreshTokenTests.PostAsync(client, tokenEndpoint,
                    PublicClientRefreshTokenTests.Proof(client, tokenEndpoint, true),
                    new Dictionary<string, string>()
                    {
                        { "grant_type", DeviceRefreshTokenTests.DeviceCodeGrantType },
                        { "device_code", deviceCode },
                        { "client_id", reg.ClientId }
                    });

                r.VerifyEqual("引き換え : token_type が DPoP", "DPoP", token.String("token_type") ?? "なし");

                string refreshToken = token.RefreshToken;

                r.Verify("引き換え : refresh_token が返る", !string.IsNullOrEmpty(refreshToken),
                    "あり", string.IsNullOrEmpty(refreshToken) ? "**なし**（" + token.ToString() + "）" : "あり（値は伏せる）");

                r.Step("(2) 証明なしで更新する");

                JsonResponse noProof = await PublicClientRefreshTokenTests.RefreshAsync(client, reg.ClientId, refreshToken, null, tokenEndpoint);

                r.VerifyEqual("証明なし : invalid_grant", "invalid_grant", noProof.Error ?? "（無い）");

                r.Step("(3) 別の鍵（RSA）の証明で更新する");

                JsonResponse otherKey = await PublicClientRefreshTokenTests.RefreshAsync(client, reg.ClientId, refreshToken,
                    PublicClientRefreshTokenTests.Proof(client, tokenEndpoint, false), tokenEndpoint);

                r.VerifyEqual("別の鍵 : invalid_grant", "invalid_grant", otherKey.Error ?? "（無い）");

                r.Step("(4) 同じ鍵（EC）の証明で更新する（断られた後も、同じ refresh_token でやり直せる）");

                JsonResponse sameKey = await PublicClientRefreshTokenTests.RefreshAsync(client, reg.ClientId, refreshToken,
                    PublicClientRefreshTokenTests.Proof(client, tokenEndpoint, true), tokenEndpoint);

                r.VerifyEqual("同じ鍵 : HTTP 200", "200", ((int)sameKey.StatusCode).ToString());
                r.VerifyEqual("同じ鍵 : token_type が DPoP", "DPoP", sameKey.String("token_type") ?? "なし");

                r.Done();
            }
        }
    }
}
