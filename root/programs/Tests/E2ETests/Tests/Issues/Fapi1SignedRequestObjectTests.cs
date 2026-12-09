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
//* クラス名        ：Fapi1SignedRequestObjectTests
//* クラス日本語名  ：RT-498 fapi1 の登録は、登録の項目によらず、署名した Request Object を伴わない認可要求を断る（FAPI 1.0 Advanced §5.2.2 の 1）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/09  玄人 幸道         新規（#498）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-498. **fapi1 の登録は、登録の項目（`require_signed_request_object`）によらず、署名した Request Object を伴わない認可要求を断る**。
    /// </summary>
    /// <remarks>
    /// **FAPI 1.0 Advanced §5.2.2 の 1 は、JWS で署名した Request Object（`request` か `request_uri`）を必須にする。**
    /// **以前は、項目を立てたとき（とサーバ全体の設定）だけ断っていた**ので、項目を立てていない `FAPI1_Client` は、
    /// 平文のクエリの要求も、フォームだけの PAR も通っていた（#497 と同じ型。#496 の棚卸しで見つけた）。
    ///
    /// - 送る要求は、fapi1 の登録がほかの点では受ける形（`code`・`openid`・`nonce`・JARM・S256 の PKCE・`redirect_uri`）にそろえる。**断る理由を、署名した Request Object が無いことに絞るため**
    /// - **断る理由は `error_description` で確かめる**（ほかの確かめで先に断られて「通った」ことにしない）
    /// - **対照**：同じ中身を `/ros` に預けた Request Object（PS256）なら認可コードを得る。PAR の `request`（JAR）なら預けられる。**normal の登録は、従来どおり平文のクエリで通る**
    /// - **値で渡す `request` は、この実装が受けない**（#446）ので、満たせる経路は `/ros` の `request_uri` と PAR の `request`
    /// </remarks>
    public class Fapi1SignedRequestObjectTests : TargetTestBase
    {
        /// <summary>code_challenge（RFC 7636 Appendix B の S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>断るときの error_description（CmnEndpoints.ValidateAuthZReqParam）の一部</summary>
        private const string SignedRequired = "as a signed request object";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public Fapi1SignedRequestObjectTests(ITestOutputHelper output) : base(output) { }

        #region RT-498.1

        /// <summary>RT-498.1 fapi1 の登録は、平文のクエリとフォームだけの PAR を invalid_request で断り、署名した Request Object なら通る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT49801_fapi1は署名したRequestObjectを伴わない認可要求を断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-498.1",
                    "**fapi1 の登録は、登録の項目で署名した Request Object を必須にしていなくても、平文のクエリの認可要求を `invalid_request` で RP へ返し、フォームだけの PAR を 400 ＋ `invalid_request` で断る。同じ中身を署名した Request Object（`/ros` の `request_uri`・PAR の `request`）で送れば通り、normal の登録は平文のクエリで通る**",
                    "**FAPI 1.0 Advanced §5.2.2 の 1 は、JWS で署名した Request Object を必須にする（shall）。**"
                    + "**以前は登録の `require_signed_request_object` を立てたときだけ断っていた**（#497 と同じ型）。"
                    + "**エラーは、項目を立てたときと同じ `invalid_request`**（PAR の口では RFC 9126 §2.3）。",
                    "FAPI 1.0 Advanced §5.2.2 / RFC 9126 §2.3 / #498");

                ClientRegistration fapi1 = Flows.Registration(client, KnownClients.Fapi1Client);
                ClientRegistration pkjwt = Flows.Registration(client, KnownClients.Fapi1PrivateKeyJwtClient);
                ClientRegistration normal = Flows.Registration(client, KnownClients.TestClient);

                r.Target("GET /authorize・POST /par・POST /ros（" + KnownClients.Fapi1Client + "（fapi1。require_signed_request_object を立てていない）・PAR は "
                    + KnownClients.Fapi1PrivateKeyJwtClient + "（fapi1。private_key_jwt）・対照=" + KnownClients.TestClient + "（normal））");

                r.Step("(1) fapi1 : 平文のクエリの認可要求（code・openid・nonce・JARM・S256 の PKCE・redirect_uri）を送る");

                AuthZResponse plain = (await Flows.AuthorizeCodeAsync(
                    client, fapi1, scope: "openid", state: "state-rt4981-1", nonce: "nonce-rt4981-1", redirectUri: fapi1.RedirectUri,
                    extra: Flows.WithJarm(Fapi1SignedRequestObjectTests.Pkce()))).Unwrap();

                Fapi1SignedRequestObjectTests.VerifyRejected(r, "平文のクエリ", plain);

                r.Step("(2) fapi1 : 同じ中身を、フォームのパラメタだけで PAR に預ける（private_key_jwt で認証する）");

                Dictionary<string, string> form = Fapi1SignedRequestObjectTests.Parameters(pkjwt, "state-rt4981-2");
                form["client_id"] = pkjwt.ClientId;
                form["client_assertion_type"] = IdPClient.JwtBearerClientAssertionType;
                form["client_assertion"] = client.ClientAssertion(pkjwt.ClientId, "PS256");

                JsonResponse formOnly = await client.PostJsonAsync(await Fapi1SignedRequestObjectTests.ParEndpointAsync(client), form);

                r.VerifyEqual("フォームだけの PAR : HTTP 400", "400", ((int)formOnly.StatusCode).ToString());
                r.VerifyEqual("フォームだけの PAR : invalid_request", "invalid_request", formOnly.Error ?? "（無い）");
                r.Verify("フォームだけの PAR : 断る理由は、署名した Request Object が無いこと（error_description）",
                    (formOnly.ErrorDescription ?? "").Contains(Fapi1SignedRequestObjectTests.SignedRequired),
                    "… " + Fapi1SignedRequestObjectTests.SignedRequired + ".", formOnly.ErrorDescription ?? "（無い）");
                r.Verify("フォームだけの PAR : request_uri を返さない", string.IsNullOrEmpty(formOnly.String("request_uri")),
                    "返さない", string.IsNullOrEmpty(formOnly.String("request_uri")) ? "返さない" : "**返した**");

                r.Step("(3) 対照 : 同じ中身を、署名した Request Object（PS256）にして /ros に預け、その request_uri で送ると、認可コードを得る");

                AuthZResponse ros = (await Flows.AuthorizeCodeViaRosAsync(
                    client, fapi1, scope: "openid", state: "state-rt4981-3", nonce: "nonce-rt4981-3", redirectUri: fapi1.RedirectUri,
                    extra: Flows.WithJarm(Fapi1SignedRequestObjectTests.Pkce()))).Unwrap();

                r.Verify("/ros の request_uri : 認可コードを得る", ros.Error == null && !string.IsNullOrEmpty(ros.Code),
                    "code",
                    !string.IsNullOrEmpty(ros.Code) ? "code" : "**error=" + (ros.Error ?? "なし") + "（" + (ros.ErrorDescription ?? "") + "）**");

                r.Step("(4) 対照 : 同じ中身を、PAR の request（PS256 の Request Object）で預けると、預けられる");

                Dictionary<string, object> ro = new Dictionary<string, object>();

                foreach (KeyValuePair<string, string> p in Fapi1SignedRequestObjectTests.Parameters(pkjwt, "state-rt4981-4"))
                {
                    ro[p.Key] = p.Value;
                }

                JsonResponse signed = await client.PostJsonAsync(await Fapi1SignedRequestObjectTests.ParEndpointAsync(client), new Dictionary<string, string>()
                {
                    { "client_id", pkjwt.ClientId },
                    { "request", await RequestObjectBuilder.CreateFapiAsync(client, pkjwt.ClientId, ro) },
                    { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                    { "client_assertion", client.ClientAssertion(pkjwt.ClientId, "PS256") }
                });

                r.VerifyEqual("PAR の request : HTTP 201", "201", ((int)signed.StatusCode).ToString());

                r.Step("(5) 対照 : normal の登録は、従来どおり平文のクエリで認可コードを得る");

                AuthZResponse normalRes = await Flows.AuthorizeCodeAsync(
                    client, normal, scope: "openid", state: "state-rt4981-5", nonce: "nonce-rt4981-5", redirectUri: normal.RedirectUri);

                r.Verify("normal : 認可コードを得る", normalRes.Error == null && !string.IsNullOrEmpty(normalRes.Code),
                    "code",
                    !string.IsNullOrEmpty(normalRes.Code) ? "code" : "**error=" + (normalRes.Error ?? "なし") + "（" + (normalRes.ErrorDescription ?? "") + "）**");

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>S256 の PKCE</summary>
        /// <returns>パラメタ</returns>
        private static Dictionary<string, string> Pkce()
        {
            return new Dictionary<string, string>()
            {
                { "code_challenge", Fapi1SignedRequestObjectTests.Challenge },
                { "code_challenge_method", "S256" }
            };
        }

        /// <summary>fapi1 の登録がほかの点では受ける認可要求のパラメタ（JARM・S256 の PKCE・nonce・redirect_uri）</summary>
        /// <param name="reg">クライアント</param>
        /// <param name="state">state</param>
        /// <returns>パラメタ</returns>
        private static Dictionary<string, string> Parameters(ClientRegistration reg, string state)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "response_mode", "jwt" },
                { "code_challenge", Fapi1SignedRequestObjectTests.Challenge },
                { "code_challenge_method", "S256" }
            };
        }

        /// <summary>Discovery が広告する PAR の口</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>URL（ローカルの URL に直したもの）</returns>
        private static async Task<string> ParEndpointAsync(IdPClient client)
        {
            JsonResponse res = await client.GetJsonAsync("/.well-known/openid-configuration");
            Assert.True(res.IsJson, "前提: Discovery 文書が JSON であること");

            string endpoint = res.String("pushed_authorization_request_endpoint");
            Assert.False(string.IsNullOrEmpty(endpoint), "前提: PAR の口が広告されていること");

            return client.ToLocalUrl(endpoint);
        }

        /// <summary>署名した Request Object が無いとして invalid_request で RP へ返し、code を返さないことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">何の要求か</param>
        /// <param name="authz">AuthZResponse（Unwrap したもの）</param>
        private static void VerifyRejected(TestReport r, string label, AuthZResponse authz)
        {
            r.Verify(label + " : code を出さない", string.IsNullOrEmpty(authz.Code),
                "出さない", string.IsNullOrEmpty(authz.Code) ? "出さなかった" : "**出した**");

            r.VerifyEqual(label + " : RP へ invalid_request を返す", "invalid_request", authz.Error ?? "（無し）");

            r.Verify(label + " : 断る理由は、署名した Request Object が無いこと（error_description）",
                (authz.ErrorDescription ?? "").Contains(Fapi1SignedRequestObjectTests.SignedRequired),
                "… " + Fapi1SignedRequestObjectTests.SignedRequired + ".", authz.ErrorDescription ?? "（無い）");
        }

        #endregion
    }
}
