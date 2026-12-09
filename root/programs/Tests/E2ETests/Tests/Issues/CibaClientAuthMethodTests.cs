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
//* クラス名        ：CibaClientAuthMethodTests
//* クラス日本語名  ：RT-501 fapi_ciba の登録は、クライアント認証を MTLS か private_key_jwt に限る（FAPI-CIBA §5.2.2）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/08  玄人 幸道         新規（#501）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-501. **fapi_ciba の登録は、クライアント認証を MTLS か `private_key_jwt` に限る**（`/ciba_authz` とトークン エンドポイント）。
    /// </summary>
    /// <remarks>
    /// **FAPI-CIBA §5.2.2 は FAPI 1.0 Advanced §5.2.2 を取り込み、その 14 はクライアント認証を MTLS か `private_key_jwt` に限る。**
    /// **以前は `ClientModePolicy` の CIBA の行が証明を問わず（Any）、`/ciba_authz` は証明を見ていなかった**（#496 の棚卸しで見つけた）。
    ///
    /// - 秘密で認証するクライアントは `TestClient4_8`（`FAPI_CIBA_Client` の写しで、`client_secret_basic` を登録した。**認証そのものは通る**）
    /// - **対照は `FAPI_CIBA_Client`（`private_key_jwt`）**：同じ要求を `client_assertion` で送ると、登録種別の判定を越えて先へ進む
    /// - **利用者に通知を送らない**：`/ciba_authz` は居ない利用者を指し（対照は `unknown_user_id`）、トークンは発行していない `auth_req_id` で引く（対照は `invalid_grant`）
    /// - トークン要求には **DPoP の証明を添える**（fapi_ciba は送信者に縛れない要求も断る。#502。断る理由を登録種別の判定に絞るため）
    /// - mTLS（`tls_client_auth`）の fapi_ciba が通ることは `RT-461.2` が測る
    /// </remarks>
    public class CibaClientAuthMethodTests : TargetTestBase
    {
        /// <summary>CIBA の grant_type</summary>
        private const string CibaGrantType = "urn:openid:params:grant-type:ciba";

        /// <summary>居ない利用者（login_hint）</summary>
        private const string UnknownUser = "rt501-nobody@example.com";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CibaClientAuthMethodTests(ITestOutputHelper output) : base(output) { }

        #region RT-501.1

        /// <summary>RT-501.1 fapi_ciba の /ciba_authz は、秘密の認証を unauthorized_client で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50101_fapi_cibaのciba_authzは秘密の認証を断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-501.1",
                    "**fapi_ciba の登録は、`/ciba_authz` で秘密（client_secret_basic）の認証を `unauthorized_client` で断る。`private_key_jwt` の登録は同じ要求で先へ進む**",
                    "**FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14 は、クライアント認証を MTLS か private_key_jwt に限る。**"
                    + "**利用者に通知を送る前（開始）に断る。** **以前は `/ciba_authz` が証明を見ておらず、秘密で通っていた。**",
                    "FAPI-CIBA §5.2.2 / FAPI 1.0 Advanced §5.2.2 / CIBA Core 1.0 §13 / #501");

                ClientRegistration secret = Flows.InjectedRegistration(client, KnownClients.TestClient4_8);
                ClientRegistration pkjwt = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("POST /ciba_authz（login_hint は居ない利用者。" + KnownClients.TestClient4_8
                    + "（fapi_ciba。client_secret_basic）・対照=" + KnownClients.FapiCibaClient + "（fapi_ciba。private_key_jwt））");

                r.Step("(1) 秘密（Basic）で認証して送る");

                JsonResponse rejected = await client.CibaAuthorizeWithBasicAuthAsync(
                    new Dictionary<string, string>()
                    {
                        { "request", await RequestObjectBuilder.CreateCibaAsync(client, secret.ClientId,
                            new Dictionary<string, object>() { { "login_hint", CibaClientAuthMethodTests.UnknownUser } }) }
                    },
                    secret.ClientId, secret.ClientSecret);

                r.VerifyEqual("HTTP 400", "400", ((int)rejected.StatusCode).ToString());
                r.VerifyEqual("unauthorized_client", "unauthorized_client", rejected.Error ?? "（無い）");
                r.Verify("断る理由は、この登録に許されない認証の方法であること（error_description）",
                    (rejected.ErrorDescription ?? "").Contains("not allowed for CIBA"),
                    "… not allowed for CIBA.", rejected.ErrorDescription ?? "（無い）");
                r.Verify("auth_req_id を返さない", string.IsNullOrEmpty(rejected.String("auth_req_id")),
                    "返さない", string.IsNullOrEmpty(rejected.String("auth_req_id")) ? "返さない" : "**返した**");

                r.Step("(2) 対照 : private_key_jwt の登録は、client_assertion で同じ要求を送ると先へ進む");

                JsonResponse accepted = await client.CibaAuthorizeWithClientAssertionAsync(
                    new Dictionary<string, string>()
                    {
                        { "request", await RequestObjectBuilder.CreateCibaAsync(client, pkjwt.ClientId,
                            new Dictionary<string, object>() { { "login_hint", CibaClientAuthMethodTests.UnknownUser } }) }
                    },
                    pkjwt.ClientId);

                r.VerifyEqual("居ない利用者なので unknown_user_id（認証と登録種別の判定は越えた）",
                    "unknown_user_id", accepted.Error ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region RT-501.2

        /// <summary>RT-501.2 fapi_ciba の CIBA のトークン要求は、秘密の認証を unauthorized_client で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50102_fapi_cibaのCIBAのトークン要求は秘密の認証を断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-501.2",
                    "**fapi_ciba の登録は、CIBA のトークン要求で秘密（client_secret）の認証を `unauthorized_client` で断る。`private_key_jwt` の登録は同じ要求で `auth_req_id` を引くところまで進む**",
                    "**FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14 は、クライアント認証を MTLS か private_key_jwt に限る。**"
                    + "**以前は CIBA の行が証明を問わず（Any）、秘密でトークンを取れた。**",
                    "FAPI-CIBA §5.2.2 / FAPI 1.0 Advanced §5.2.2 / RFC 6749 §5.2 / #501");

                ClientRegistration secret = Flows.InjectedRegistration(client, KnownClients.TestClient4_8);
                ClientRegistration pkjwt = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("POST /token（grant_type=ciba。発行していない auth_req_id。DPoP の証明を添える。"
                    + KnownClients.TestClient4_8 + "・対照=" + KnownClients.FapiCibaClient + "）");

                r.Step("(1) 秘密（本文の client_secret）で認証して送る");

                JsonResponse rejected = await client.TokenWithDPoPAsync(new Dictionary<string, string>()
                {
                    { "grant_type", CibaClientAuthMethodTests.CibaGrantType },
                    { "auth_req_id", "rt501-" + Guid.NewGuid().ToString("N") },
                    { "client_id", secret.ClientId },
                    { "client_secret", secret.ClientSecret }
                });

                r.VerifyEqual("HTTP 400", "400", ((int)rejected.StatusCode).ToString());
                r.VerifyEqual("unauthorized_client", "unauthorized_client", rejected.Error ?? "（無い）");
                r.Verify("断る理由は、この登録に許されない経路であること（error_description）",
                    (rejected.ErrorDescription ?? "").Contains("not allowed to use this flow"),
                    "… not allowed to use this flow.", rejected.ErrorDescription ?? "（無い）");

                r.Step("(2) 対照 : private_key_jwt の登録は、client_assertion で送ると auth_req_id を引くところまで進む");

                JsonResponse accepted = await client.TokenWithDPoPAsync(new Dictionary<string, string>()
                {
                    { "grant_type", CibaClientAuthMethodTests.CibaGrantType },
                    { "auth_req_id", "rt501-" + Guid.NewGuid().ToString("N") },
                    { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                    { "client_assertion", client.ClientAssertion(pkjwt.ClientId) }
                });

                r.VerifyEqual("発行していない auth_req_id なので invalid_grant（認証と登録種別の判定は越えた）",
                    "invalid_grant", accepted.Error ?? "（無い）");

                r.Done();
            }
        }

        #endregion
    }
}
