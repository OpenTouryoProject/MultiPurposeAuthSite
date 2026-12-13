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
//* クラス名        ：CibaSenderConstraintTests
//* クラス日本語名  ：RT-502 fapi_ciba の登録は、送信者に縛れないトークン要求を断る（FAPI-CIBA §5.2.2）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/08  玄人 幸道         新規（#502）
//*  2026/12/08  玄人 幸道         fapi_ciba の /ciba_authz・CIBA のトークン要求を client_assertion で認証する（fapi_ciba は MTLS か private_key_jwt に限る。#501）
//*  2026/12/13  玄人 幸道         RT-487.3（fapi_ciba の登録の CIBA で出す access_token・id_token は PS256 か ES256 で署名する）を足した（#487）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-502. **fapi_ciba の登録は、登録の項目によらず、送信者に縛れない（DPoP の証明も証明書も無い）CIBA のトークン要求を断る**。
    /// </summary>
    /// <remarks>
    /// **FAPI-CIBA §5.2.2 は、FAPI 1.0 Advanced §5.2.2 を取り込む**（除外を挙げていない）。その 5 は、送信者に縛ったアクセス トークンだけを出すことを求める。
    /// **以前は、縛りの登録の項目を立てていない fapi_ciba の登録に、Bearer のトークンを出していた**（#429 は fapi2 だけだった。#496 の棚卸しで見つけた）。
    ///
    /// - **断るのは auth_req_id を使う前**（断られた後に、同じ auth_req_id でやり直せる）
    /// - **fapi1 は `RT-499.*`、fapi2 は `RT-429.*`**
    /// - クライアントは `FAPI_CIBA_Client`（fapi_ciba。縛りの登録の項目は立てていない）
    /// - **認証デバイスの宛先は利用者ごとに 1 つ**なので、ほかの CIBA のテストと同じ集まりで、順に流す（`CibaTests.DeviceCollection`）
    /// </remarks>
    [Collection(CibaTests.DeviceCollection)]
    public class CibaSenderConstraintTests : TargetTestBase
    {
        /// <summary>CIBA のグラント（CIBA Core 1.0 §10.1）</summary>
        private const string CibaGrantType = "urn:openid:params:grant-type:ciba";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CibaSenderConstraintTests(ITestOutputHelper output) : base(output) { }

        #region RT-502.1

        /// <summary>RT-502.1 fapi_ciba の CIBA のトークン要求は、送信者に縛れなければ断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50201_fapi_cibaのトークン要求は縛りが無ければ断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-502.1",
                    "**fapi_ciba の登録の CIBA のトークン要求は、DPoP の証明も証明書も無ければ `invalid_request` で断る。断られた auth_req_id は使っておらず、DPoP の証明を添えれば引き換えられる**",
                    "**FAPI-CIBA は、FAPI 1.0 Advanced の認可サーバの規定を取り込み、送信者に縛ったトークンだけを出すことを求める**（§5.2.2。FAPI 1.0 Advanced §5.2.2 の 5）。"
                    + "**以前は、縛りの登録の項目を立てていない fapi_ciba の登録に、Bearer のトークンを出していた**（#429 は fapi2 だけだった）。",
                    "FAPI-CIBA §5.2.2 / FAPI 1.0 Advanced §5.2.2 / #502");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("POST /token（grant_type=ciba。client_name=" + KnownClients.FapiCibaClient + "。fapi_ciba）");

                r.Step("(1) 認証デバイスを登録し、CIBA の要求を送り、認証デバイスで許可する");

                (string AccessToken, string DeviceToken) device = await CibaTests.RegisterDeviceAsync(r, client);

                JsonResponse start = await CibaTests.StartAsync(client, reg, "E2E-" + Guid.NewGuid().ToString("N").Substring(0, 8));
                string authReqId = start.String("auth_req_id");

                Assert.False(string.IsNullOrEmpty(authReqId), "前提: auth_req_id が返ること（" + start.ToString() + "）");

                await CibaTests.ReceivePushAsync(r, client, authReqId, device.DeviceToken);

                JsonResponse answer = await client.CibaPushResultAsync(device.AccessToken, authReqId, "true");

                Assert.Equal(200, (int)answer.StatusCode);

                r.Step("(2) DPoP の証明を添えずに、トークンを要求する");

                JsonResponse bare = await client.TokenAsync(CibaSenderConstraintTests.TokenForm(client, reg, authReqId));

                r.VerifyEqual("invalid_request", "invalid_request", bare.Error ?? "（無い）");
                r.Verify("断る理由は、送信者の拘束が無いこと（error_description）",
                    (bare.ErrorDescription ?? "").Contains("sender-constrained"),
                    "sender-constrained …", bare.ErrorDescription ?? "（無い）");
                r.Verify("トークンを出さない", string.IsNullOrEmpty(bare.AccessToken),
                    "出さない", string.IsNullOrEmpty(bare.AccessToken) ? "出さない" : "**出した**");

                r.Step("(3) 同じ auth_req_id で、DPoP の証明を添えて要求する");

                JsonResponse token = await client.TokenWithDPoPAsync(CibaSenderConstraintTests.TokenForm(client, reg, authReqId));

                r.VerifyEqual("HTTP 200（断られた auth_req_id は使っていない）", "200", ((int)token.StatusCode).ToString());
                r.VerifyEqual("token_type が DPoP", "DPoP", token.String("token_type") ?? "（無し）");

                r.Done();
            }
        }

        #endregion

        #region RT-487.3

        /// <summary>RT-487.3 fapi_ciba の登録の CIBA で出すトークンの署名の alg</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48703_fapi_cibaのトークンはPS256かES256で署名する(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-487.3",
                    "署名の alg を登録していない fapi_ciba の登録に、CIBA で出す access_token と id_token は、PS256 か ES256 で署名する",
                    "**FAPI-CIBA §7.10 は、認可サーバの JWS を PS256 か ES256 に限り、`none` を使わないことを求める**"
                    + "（§7.6 は FAPI 1.0 Advanced §8.6 の規定に従うこととする）。"
                    + "**fapi1 の登録の既定は `RT-394.1` が、CIBA の署名した要求の alg は `RT-395.2` が測るが、fapi_ciba の登録が出すトークンの alg は測っていなかった。**"
                    + "**種データの fapi_ciba の登録は、署名の alg を登録していない**（既定の alg を測る）。",
                    "FAPI-CIBA ID1 §7.10 / FAPI-CIBA ID1 §7.6 / #487");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("POST /token（grant_type=ciba。client_name=" + KnownClients.FapiCibaClient + "。fapi_ciba）");

                r.Step("(1) 認証デバイスを登録し、CIBA の要求を送り、認証デバイスで許可する");

                (string AccessToken, string DeviceToken) device = await CibaTests.RegisterDeviceAsync(r, client);

                JsonResponse start = await CibaTests.StartAsync(client, reg, "E2E-" + Guid.NewGuid().ToString("N").Substring(0, 8));
                string authReqId = start.String("auth_req_id");

                Assert.False(string.IsNullOrEmpty(authReqId), "前提: auth_req_id が返ること（" + start.ToString() + "）");

                await CibaTests.ReceivePushAsync(r, client, authReqId, device.DeviceToken);

                JsonResponse answer = await client.CibaPushResultAsync(device.AccessToken, authReqId, "true");

                Assert.Equal(200, (int)answer.StatusCode);

                r.Step("(2) DPoP の証明を添えて、トークンを要求する");

                JsonResponse token = await client.TokenWithDPoPAsync(CibaSenderConstraintTests.TokenForm(client, reg, authReqId));

                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: access_token が返ること（" + token.ToString() + "）");

                string idToken = token.String("id_token");

                Assert.False(string.IsNullOrEmpty(idToken), "前提: id_token が返ること（scope に openid が在る）");

                string atAlg = Jwt.Header(token.AccessToken).GetProperty("alg").GetString();
                string idAlg = Jwt.Header(idToken).GetProperty("alg").GetString();

                r.Verify("access_token の alg は PS256 か ES256", atAlg == "PS256" || atAlg == "ES256",
                    "PS256 か ES256", atAlg ?? "（無い）");
                r.Verify("id_token の alg は PS256 か ES256", idAlg == "PS256" || idAlg == "ES256",
                    "PS256 か ES256", idAlg ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>CIBA のトークン要求のフォーム（client_assertion。fapi_ciba は MTLS か private_key_jwt に限る。#501）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="authReqId">auth_req_id</param>
        /// <returns>フォーム（client_assertion は呼ぶたびに作る。jti は使い捨て）</returns>
        private static Dictionary<string, string> TokenForm(IdPClient client, ClientRegistration reg, string authReqId)
        {
            return new Dictionary<string, string>()
            {
                { "grant_type", CibaSenderConstraintTests.CibaGrantType },
                { "auth_req_id", authReqId },
                { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                { "client_assertion", client.ClientAssertion(reg.ClientId) }
            };
        }

        #endregion
    }
}
