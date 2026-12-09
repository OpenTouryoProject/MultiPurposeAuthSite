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
//* クラス名        ：Fapi2ParRequiredTests
//* クラス日本語名  ：RT-497 fapi2 の登録は、登録の項目によらず、PAR を使わない認可要求を断る（FAPI 2.0 Security Profile §5.3.2.2 の 2・3）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/09  玄人 幸道         新規（#497）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-497. **fapi2 の登録は、登録の項目（`require_pushed_authorization_requests`）によらず、PAR を使わない認可要求を断る**。
    /// </summary>
    /// <remarks>
    /// **FAPI 2.0 Security Profile §5.3.2.2 の 2・3 は、PAR を必須にし、PAR を使わない認可要求を断ることを求める。**
    /// **以前は、項目を立てたとき（とサーバ全体の設定）だけ断っていた**ので、項目を立てていない `FAPI2_Client` は、
    /// 平文のクエリの要求も、`/ros`（独自）に預けた `request_uri` の要求も通っていた（#429 と同じ型。#496 の棚卸しで見つけた）。
    ///
    /// - 送る要求は、fapi2 の登録がほかの点では受ける形（`code`・`openid`・`nonce`・S256 の PKCE・`redirect_uri`。Request Object は PS256）にそろえる。**断る理由を、PAR を使わないことに絞るため**
    /// - **断る理由は `error_description` で確かめる**（ほかの確かめで先に断られて「通った」ことにしない）
    /// - **対照**：同じ登録が PAR（自己テストの PAR のボタン）なら認可コードを得る。**normal の登録は、従来どおり平文のクエリで通る**
    /// - **`/ros` に預けること自体は断らない**（断るのは認可エンドポイントだけ。#497 の決め）
    /// </remarks>
    public class Fapi2ParRequiredTests : TargetTestBase
    {
        /// <summary>code_challenge（RFC 7636 Appendix B の S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>断るときの error_description（CmnEndpoints.ValidateAuthZReqParam）の一部</summary>
        private const string ParRequired = "must use the pushed authorization request";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public Fapi2ParRequiredTests(ITestOutputHelper output) : base(output) { }

        #region RT-497.1

        /// <summary>RT-497.1 fapi2 の登録は、平文のクエリと /ros の request_uri の認可要求を invalid_request で断り、PAR なら通る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT49701_fapi2はPARを使わない認可要求を断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-497.1",
                    "**fapi2 の登録は、登録の項目で PAR を必須にしていなくても、平文のクエリの認可要求と `/ros` に預けた `request_uri` の認可要求を `invalid_request` で断る。同じ登録が PAR で預ければ認可コードを得られ、normal の登録は平文のクエリで通る**",
                    "**FAPI 2.0 Security Profile §5.3.2.2 の 2・3 は、PAR を必須にし、PAR を使わない認可要求を断る（shall）。**"
                    + "**以前は登録の `require_pushed_authorization_requests` を立てたときだけ断っていた**（#429 と同じ型）。"
                    + "**エラーは、項目を立てたときと同じ `invalid_request`**（RFC 9126 §4・§2.3）。",
                    "FAPI 2.0 Security Profile §5.3.2.2 / RFC 9126 §4・§2.3 / #497");

                ClientRegistration fapi2 = Flows.Registration(client, KnownClients.Fapi2Client);
                ClientRegistration normal = Flows.Registration(client, KnownClients.TestClient);

                r.Target("GET /authorize（" + KnownClients.Fapi2Client + "（fapi2。require_pushed_authorization_requests を立てていない）・対照="
                    + KnownClients.TestClient + "（normal））");

                r.Step("(1) fapi2 : 平文のクエリの認可要求（code・openid・nonce・S256 の PKCE・redirect_uri）を送る");

                AuthZResponse plain = await Flows.AuthorizeCodeAsync(
                    client, fapi2, scope: "openid", state: "state-rt4971-1", nonce: "nonce-rt4971-1", redirectUri: fapi2.RedirectUri,
                    extra: new Dictionary<string, string>()
                    {
                        { "code_challenge", Fapi2ParRequiredTests.Challenge },
                        { "code_challenge_method", "S256" }
                    });

                r.VerifyEqual("平文のクエリ : invalid_request", "invalid_request", plain.Error ?? (string.IsNullOrEmpty(plain.Code) ? "（無い）" : "**code が返った**"));
                r.Verify("平文のクエリ : 断る理由は、PAR を使っていないこと（error_description）",
                    (plain.ErrorDescription ?? "").Contains(Fapi2ParRequiredTests.ParRequired),
                    "This client must use the pushed authorization request (PAR).", plain.ErrorDescription ?? "（無い）");
                r.Verify("平文のクエリ : code を出さない", string.IsNullOrEmpty(plain.Code),
                    "出さない", string.IsNullOrEmpty(plain.Code) ? "出さない" : "**出した**");

                r.Step("(2) fapi2 : 同じ中身の Request Object（PS256）を /ros に預け、その request_uri で認可要求を送る");

                string requestObject = await RequestObjectBuilder.CreateFapiAsync(client, fapi2.ClientId, new Dictionary<string, object>()
                {
                    { "response_type", "code" },
                    { "scope", "openid" },
                    { "redirect_uri", fapi2.RedirectUri },
                    { "state", "state-rt4971-2" },
                    { "nonce", "nonce-rt4971-2" },
                    { "code_challenge", Fapi2ParRequiredTests.Challenge },
                    { "code_challenge_method", "S256" }
                });

                string requestUri = await RequestObjectBuilder.RegisterAsync(client, requestObject);

                r.Verify("/ros は預かる（断るのは認可エンドポイントだけ。#497 の決め）", !string.IsNullOrEmpty(requestUri),
                    "request_uri を返す", string.IsNullOrEmpty(requestUri) ? "**返さない**" : "返した");

                Assert.False(string.IsNullOrEmpty(requestUri), "前提: /ros が Request Object を預かること");

                //  **request_uri は URL エンコードしない**（RequestObjectBuilder.BuildAuthorizeUrlAsync と同じ）。
                AuthZResponse viaRos = await client.AuthorizeAndGrantAsync(client.Target.Url("/authorize?request_uri=" + requestUri));

                r.VerifyEqual("/ros の request_uri : invalid_request", "invalid_request", viaRos.Error ?? (string.IsNullOrEmpty(viaRos.Code) ? "（無い）" : "**code が返った**"));
                r.Verify("/ros の request_uri : 断る理由は、PAR を使っていないこと（error_description）",
                    (viaRos.ErrorDescription ?? "").Contains(Fapi2ParRequiredTests.ParRequired),
                    "This client must use the pushed authorization request (PAR).", viaRos.ErrorDescription ?? "（無い）");

                r.Step("(3) 対照 : 同じ登録が PAR で預ければ、認可コードを得る（自己テストの PAR のボタン）");

                string parUrl = await client.StartFapi2ParSelfTestAsync();

                Assert.False(string.IsNullOrEmpty(parUrl), "前提: 自己テストが PAR に預けられること（RT-246.1）");

                AuthZResponse viaPar = await client.AuthorizeAndGrantAsync(parUrl);

                r.Verify("PAR : 認可コードを得る", viaPar.Error == null && !string.IsNullOrEmpty(viaPar.Code),
                    "code",
                    !string.IsNullOrEmpty(viaPar.Code) ? "code" : "**error=" + (viaPar.Error ?? "なし") + "（" + (viaPar.ErrorDescription ?? "") + "）**");

                r.Step("(4) 対照 : normal の登録は、従来どおり平文のクエリで認可コードを得る");

                AuthZResponse normalRes = await Flows.AuthorizeCodeAsync(
                    client, normal, scope: "openid", state: "state-rt4971-4", nonce: "nonce-rt4971-4", redirectUri: normal.RedirectUri);

                r.Verify("normal : 認可コードを得る", normalRes.Error == null && !string.IsNullOrEmpty(normalRes.Code),
                    "code",
                    !string.IsNullOrEmpty(normalRes.Code) ? "code" : "**error=" + (normalRes.Error ?? "なし") + "（" + (normalRes.ErrorDescription ?? "") + "）**");

                r.Done();
            }
        }

        #endregion
    }
}
