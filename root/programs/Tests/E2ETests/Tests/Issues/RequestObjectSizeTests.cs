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
//* クラス名        ：RequestObjectSizeTests
//* クラス日本語名  ：RT-513 預ける要求の大きさ（ストアの方言によらない）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#513）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-513. **預ける要求（PAR・`/ros`）の大きさで、ストアの方言によって結果が変わらない**。
    /// </summary>
    /// <remarks>
    /// **以前は、Oracle・PostgreSQL のストアだけ、預ける値（要求の JSON）が 2000 文字を超えると 500 になっていた**
    /// （`RequestObject.Value` の列が 2000 文字。SQL Server は `nvarchar(max)`。Oracle は 4000 文字を超えるパラメタも例外にしていた。#513）。
    /// **列を広げ（Oracle は NCLOB、PostgreSQL は text）、1 件の大きさの上限を設定（`RequestObjectMaxLength`。既定 65536 文字）で決めた。**
    ///
    /// - **方言の差は、`-UserStoreType` を替えて同じテストを回して測る**（`mem` の通しでは、直す前も通る）
    /// - **長い値は 4000 文字を超える**ようにした（Oracle の型を指定しないパラメタの境目。#331）
    /// </remarks>
    public class RequestObjectSizeTests : TargetTestBase
    {
        /// <summary>RFC 7636 附録 B の code_challenge（S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>長い state（預ける値が 4000 文字を超える長さ）</summary>
        private const int LongLength = 4500;

        /// <summary>上限（既定 65536 文字）を超える state</summary>
        private const int TooLongLength = 70000;

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public RequestObjectSizeTests(ITestOutputHelper output) : base(output) { }

        #region RT-513.1

        /// <summary>RT-513.1 預ける値が 4000 文字を超える要求も、PAR と /ros が預かり、認可コードが返る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT51301_長い要求もPARとrosが預かる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-513.1",
                    "**預ける値が 4000 文字を超える要求（`state` が " + LongLength + " 文字）も、PAR と `/ros` が預かり、その `request_uri` で認可コードと同じ `state` が返る**",
                    "**ストアの方言によらず、同じ要求を同じに扱う。** **以前は Oracle・PostgreSQL のストアだけ、預ける値が 2000 文字を超えると 500 になっていた**"
                    + "（`RequestObject.Value` の列の幅。#513）。**上限（`RequestObjectMaxLength`。既定 65536 文字）の内なら預かる。**",
                    "RFC 9126 §2.2 / RFC 9101 §5.2 / #513");

                string state = new string('s', LongLength);
                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("POST /par（" + KnownClients.AuthenticationDeviceWeb + "。client_id だけ）・POST /ros（" + KnownClients.TestClient + "）。state は " + LongLength + " 文字");

                r.Step("(1) PAR に預け、request_uri で認可コードを取る");

                AuthZResponse viaPar = await Flows.AuthorizeCodeViaParAsync(
                    client, pub, scope: "openid", state: state, nonce: "nonce-rt5131",
                    redirectUri: pub.RedirectUri,
                    extra: new Dictionary<string, string>()
                    {
                        { "code_challenge", RequestObjectSizeTests.Challenge },
                        { "code_challenge_method", "S256" }
                    });

                r.Verify("PAR : 認可コードが返る（預かった）", !string.IsNullOrEmpty(viaPar.Code),
                    "返る", string.IsNullOrEmpty(viaPar.Code) ? "**返らない**（" + viaPar.ToString() + "）" : "返る");
                r.Verify("PAR : 同じ state が返る", viaPar.State == state,
                    LongLength + " 文字の同じ値", viaPar.State == null ? "（無い）" : viaPar.State.Length + " 文字" + (viaPar.State == state ? "の同じ値" : "（**違う値**）"));

                r.Step("(2) /ros に署名した Request Object を預け、request_uri で認可コードを取る");

                string requestUri = await RequestObjectBuilder.RegisterAsync(client,
                    await RequestObjectBuilder.CreateAsync(client, reg.ClientId,
                        new Dictionary<string, object>()
                        {
                            { "response_type", "code" },
                            { "redirect_uri", reg.RedirectUri },
                            { "scope", "openid" },
                            { "state", state },
                            { "nonce", "nonce-rt5131" }
                        }));

                r.Verify("/ros : request_uri が返る（預かった）", !string.IsNullOrEmpty(requestUri),
                    "返る", string.IsNullOrEmpty(requestUri) ? "**返らない**" : "返る");

                Assert.False(string.IsNullOrEmpty(requestUri), "前提: /ros が預かること");

                AuthZResponse viaRos = await client.AuthorizeAndGrantAsync(client.Target.Url(
                    "/authorize?client_id=" + System.Uri.EscapeDataString(reg.ClientId) + "&request_uri=" + requestUri));

                r.Verify("/ros : 認可コードが返る", !string.IsNullOrEmpty(viaRos.Code),
                    "返る", string.IsNullOrEmpty(viaRos.Code) ? "**返らない**（" + viaRos.ToString() + "）" : "返る");
                r.Verify("/ros : 同じ state が返る", viaRos.State == state,
                    LongLength + " 文字の同じ値", viaRos.State == null ? "（無い）" : viaRos.State.Length + " 文字" + (viaRos.State == state ? "の同じ値" : "（**違う値**）"));

                r.Done();
            }
        }

        #endregion

        #region RT-513.2

        /// <summary>RT-513.2 上限を超える要求は、PAR が 413（invalid_request）、/ros が invalid_request_object で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT51302_上限を超える要求はPARとrosが断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-513.2",
                    "**預ける値が上限（`RequestObjectMaxLength`。既定 65536 文字）を超える要求（`state` が " + TooLongLength + " 文字）は、PAR が `413`（`invalid_request`）、`/ros` が `invalid_request_object`（400）で断る（500 にしない）**",
                    "**1 件の大きさの上限を、ストアの方言によらず設定で決める**（#513。以前は Oracle・PostgreSQL だけ 500、SQL Server・`mem` は上限なしで預かっていた）。"
                    + "**RFC 9126 §2.3 は、AS が許す大きさを超えた PAR の要求に 413 を挙げる**（本文はトークン エンドポイントと同じ形の `error`）。**`/ros` は PAR ではない独自の口なので、ほかの断りと同じ 400。**",
                    "RFC 9126 §2.3 / RFC 6749 §5.2 / #513");

                string state = new string('s', TooLongLength);
                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);
                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("POST /par（" + KnownClients.AuthenticationDeviceWeb + "。client_id だけ）・POST /ros（" + KnownClients.TestClient + "）。state は " + TooLongLength + " 文字");

                r.Step("(1) PAR に預ける");

                AuthZResponse viaPar = await Flows.AuthorizeCodeViaParAsync(
                    client, pub, scope: "openid", state: state, nonce: "nonce-rt5132",
                    redirectUri: pub.RedirectUri,
                    extra: new Dictionary<string, string>()
                    {
                        { "code_challenge", RequestObjectSizeTests.Challenge },
                        { "code_challenge_method", "S256" }
                    });

                r.VerifyEqual("PAR : HTTP 413（Payload Too Large）", "413", ((int)viaPar.StatusCode).ToString());
                r.VerifyEqual("PAR : invalid_request", "invalid_request", viaPar.Error ?? "（無い）");
                r.Verify("PAR : 断る理由が大きさ", (viaPar.ErrorDescription ?? "").Contains("too large"),
                    "The request is too large.", viaPar.ErrorDescription ?? "（無い）");

                r.Step("(2) /ros に預ける");

                JsonResponse ros = await client.PostTextAsync(RequestObjectBuilder.RegistrationPath,
                    await RequestObjectBuilder.CreateAsync(client, reg.ClientId,
                        new Dictionary<string, object>()
                        {
                            { "response_type", "code" },
                            { "redirect_uri", reg.RedirectUri },
                            { "scope", "openid" },
                            { "state", state },
                            { "nonce", "nonce-rt5132" }
                        }));

                r.VerifyEqual("/ros : HTTP 400", "400", ((int)ros.StatusCode).ToString());
                r.VerifyEqual("/ros : invalid_request_object", "invalid_request_object", ros.Error ?? "（無い）");

                r.Done();
            }
        }

        #endregion
    }
}
