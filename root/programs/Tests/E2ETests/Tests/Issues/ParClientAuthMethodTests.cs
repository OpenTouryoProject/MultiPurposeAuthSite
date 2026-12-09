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
//* クラス名        ：ParClientAuthMethodTests
//* クラス日本語名  ：RT-503 PAR の口も、クライアント認証の証明を登録種別と経路に突き合わせる（FAPI 1.0 Advanced §5.2.2 の 14）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/09  玄人 幸道         新規（#503）
//*  2026/12/09  玄人 幸道         RT-503.1 の fapi1 の要求は、PAR の request（Request Object）で送る（fapi1 は署名した Request Object が必須になった。#498）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-503. **PAR の口も、クライアント認証の証明を、登録種別と経路（`ClientModePolicy`）に突き合わせる**。
    /// </summary>
    /// <remarks>
    /// **FAPI 1.0 Advanced §5.2.2 の 14 は、クライアント認証を MTLS か `private_key_jwt` に限る**（FAPI 2.0 も同じ）。
    /// **以前は PAR の口が証明を捨てていた**ので、方法を明示していない fapi1 の登録（`FAPI1_Client`）が、`client_secret` で要求を預けられた
    /// （トークン エンドポイントは同じ認証を断るので、トークンは出なかった。#501 の派生で見つけた）。
    /// **fapi2 は、秘密で認証する種データ（`TestClient_47`。`client_secret_post`）で測る。**
    ///
    /// - 預ける要求は、fapi1 の登録が受ける形（`code`・JARM・S256 の PKCE・`nonce`）にそろえる。**断る理由を、認証の証明に絞るため**
    /// - **対照は 2 つ**：`private_key_jwt` の fapi1 の登録（`FAPI1_PrivateKeyJwt_Client`）は同じ要求を預けられる。normal の登録（`TestClient`）は、従来どおり `client_secret` で預けられる
    /// </remarks>
    public class ParClientAuthMethodTests : TargetTestBase
    {
        /// <summary>code_challenge（RFC 7636 Appendix B の S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ParClientAuthMethodTests(ITestOutputHelper output) : base(output) { }

        #region RT-503.1

        /// <summary>RT-503.1 PAR の口は、fapi1・fapi2 の登録の client_secret の認証を unauthorized_client で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50301_PARの口はFAPIの登録の秘密の認証を断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-503.1",
                    "**PAR の口は、fapi1・fapi2 の登録の `client_secret` の認証を `unauthorized_client` で断り、`request_uri` を返さない。`private_key_jwt` の fapi1 と、`client_secret` の normal の登録は、同じ形の要求を預けられる**",
                    "**FAPI 1.0 Advanced §5.2.2 の 14 は、クライアント認証を MTLS か private_key_jwt に限る。**"
                    + "**RFC 9126 §2・§2.1 は、PAR の口でトークン エンドポイントと同じ方法・規則のクライアント認証を求める**ので、同じ表（`ClientModePolicy`）で判定する。"
                    + "**以前は PAR の口が証明を捨てていた。**",
                    "FAPI 1.0 Advanced §5.2.2 / RFC 9126 §2・§2.1・§2.3 / #503");

                ClientRegistration fapi1 = Flows.Registration(client, KnownClients.Fapi1Client);
                ClientRegistration fapi2 = Flows.InjectedRegistration(client, KnownClients.TestClient_47);
                ClientRegistration pkjwt = Flows.Registration(client, KnownClients.Fapi1PrivateKeyJwtClient);
                ClientRegistration normal = Flows.Registration(client, KnownClients.TestClient);

                JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");
                string endpoint = client.ToLocalUrl(discovery.String("pushed_authorization_request_endpoint"));

                r.Target("POST /par（" + KnownClients.Fapi1Client + "（fapi1。方法を明示しない）・"
                    + KnownClients.TestClient_47 + "（fapi2。client_secret_post）・対照="
                    + KnownClients.Fapi1PrivateKeyJwtClient + "（fapi1。private_key_jwt）・" + KnownClients.TestClient + "（normal））");

                r.Step("(1) fapi1 : client_secret（Basic）で認証して預ける");

                //  **fapi1 の要求は Request Object（PS256）の request で送る**（fapi1 の登録は、フォームだけの PAR を断る。FAPI 1.0 Advanced §5.2.2 の 1。#498）。
                //    **要求の確かめを通った後に、認証の方法の判定で断られる**（下の error_description で確かめる）。
                JsonResponse rejected = await client.PostJsonWithBasicAuthAsync(endpoint,
                    await ParClientAuthMethodTests.SignedFormAsync(client, fapi1, "state-rt5031-1"), fapi1.ClientId, fapi1.ClientSecret);

                r.VerifyEqual("HTTP 400", "400", ((int)rejected.StatusCode).ToString());
                r.VerifyEqual("unauthorized_client", "unauthorized_client", rejected.Error ?? "（無い）");
                r.Verify("断る理由は、この経路に許されない認証の方法であること（error_description）",
                    (rejected.ErrorDescription ?? "").Contains("not allowed for this flow"),
                    "… not allowed for this flow.", rejected.ErrorDescription ?? "（無い）");
                r.Verify("request_uri を返さない", string.IsNullOrEmpty(rejected.String("request_uri")),
                    "返さない", string.IsNullOrEmpty(rejected.String("request_uri")) ? "返さない" : "**返した**");

                r.Step("(1') fapi2 : client_secret（本文。client_secret_post の登録）で認証して預ける");

                //  **秘密で認証する fapi2 の種データ（`TestClient_47`。#424）で測る**（判定は fapi1 と同じ、認可コードの行）。
                Dictionary<string, string> fapi2Form = ParClientAuthMethodTests.Form(fapi2, "state-rt5031-1b");
                fapi2Form["client_id"] = fapi2.ClientId;
                fapi2Form["client_secret"] = fapi2.ClientSecret;

                JsonResponse fapi2Rejected = await client.PostJsonAsync(endpoint, fapi2Form);

                r.VerifyEqual("fapi2 : HTTP 400", "400", ((int)fapi2Rejected.StatusCode).ToString());
                r.VerifyEqual("fapi2 : unauthorized_client", "unauthorized_client", fapi2Rejected.Error ?? "（無い）");
                r.Verify("fapi2 : 断る理由は、この経路に許されない認証の方法であること（error_description）",
                    (fapi2Rejected.ErrorDescription ?? "").Contains("not allowed for this flow"),
                    "… not allowed for this flow.", fapi2Rejected.ErrorDescription ?? "（無い）");

                r.Step("(2) 対照 : private_key_jwt の fapi1 の登録は、client_assertion（PS256）で同じ形の要求を預けられる");

                Dictionary<string, string> withAssertion = await ParClientAuthMethodTests.SignedFormAsync(client, pkjwt, "state-rt5031-2");
                withAssertion["client_id"] = pkjwt.ClientId;
                withAssertion["client_assertion_type"] = IdPClient.JwtBearerClientAssertionType;
                withAssertion["client_assertion"] = client.ClientAssertion(pkjwt.ClientId, "PS256");

                JsonResponse accepted = await client.PostJsonAsync(endpoint, withAssertion);

                r.VerifyEqual("fapi1（private_key_jwt） : HTTP 201", "201", ((int)accepted.StatusCode).ToString());

                r.Step("(3) 対照 : normal の登録は、従来どおり client_secret（Basic）で預けられる");

                JsonResponse normalRes = await client.PostJsonWithBasicAuthAsync(endpoint,
                    ParClientAuthMethodTests.Form(normal, "state-rt5031-3"), normal.ClientId, normal.ClientSecret);

                r.VerifyEqual("normal（client_secret） : HTTP 201", "201", ((int)normalRes.StatusCode).ToString());

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>預ける要求（code・JARM・S256 の PKCE・nonce。fapi1 の登録が受ける形）</summary>
        /// <param name="reg">クライアント</param>
        /// <param name="state">state</param>
        /// <returns>フォーム（クライアント認証の値は含まない）</returns>
        private static Dictionary<string, string> Form(ClientRegistration reg, string state)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "response_mode", "jwt" },      // fapi1 は JARM の要求だけを受ける（#381）
                { "code_challenge", ParClientAuthMethodTests.Challenge },
                { "code_challenge_method", "S256" }
            };
        }

        /// <summary>`Form` と同じパラメタを、Request Object（PS256）の request にしたフォーム（fapi1 の登録。#498）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント（`jwk_rsa_publickey` を登録したもの）</param>
        /// <param name="state">state</param>
        /// <returns>フォーム（request だけ。認証は呼び出し側で足す）</returns>
        /// <remarks>**fapi1 の登録は、フォームだけの PAR を断る**（FAPI 1.0 Advanced §5.2.2 の 1。#498）。</remarks>
        private static async Task<Dictionary<string, string>> SignedFormAsync(IdPClient client, ClientRegistration reg, string state)
        {
            Dictionary<string, object> ro = new Dictionary<string, object>();

            foreach (KeyValuePair<string, string> p in ParClientAuthMethodTests.Form(reg, state))
            {
                ro[p.Key] = p.Value;
            }

            return new Dictionary<string, string>()
            {
                { "request", await RequestObjectBuilder.CreateFapiAsync(client, reg.ClientId, ro) }
            };
        }

        #endregion
    }
}
