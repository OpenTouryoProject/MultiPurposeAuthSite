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
//* クラス名        ：ResponseBindingTests
//* クラス日本語名  ：RT-445 SAML2 の応答は、HTTP-POST だけで返す
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/30  玄人 幸道         新規（#445）
//**********************************************************************************

using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Saml
{
    /// <summary>
    /// RT-445. **SAML2 の IdP は、`<Response>` を HTTP-POST だけで返す**（SAML Profiles §4.1.2 の手順 5）。
    /// </summary>
    /// <remarks>
    /// **以前は、要求の `ProtocolBinding` に従い、無ければ HTTP-Redirect で返していた。**
    /// **SAML Profiles §4.1.2 の手順 5 は、応答に HTTP-Redirect を使うことを禁じる**（MUST NOT。応答は URL の長さの上限を超えやすい）。
    /// **§4.1.3.5 も、HTTP-POST と HTTP-Artifact だけを挙げる**（この IdP は Artifact を持たない）。
    ///
    /// **`ProtocolBinding` が HTTP-Redirect でも、断らずに POST で返す**（Open棟梁 の部品に `UnsupportedBinding` が無く、
    /// 断ると Redirect を求める SP が SSO できなくなるため。#445 で決めた）。
    ///
    /// - 要求は `TestClient_21` の鍵で署名して送る（`Saml2.SignedRequestQuery`。IdP は署名の無い要求を断る。#400）
    /// - **`Audience` は SP の entityID**（`RT-389.1` と同じ確かめ。以前は Redirect の応答を `RT-389.2` が測っていた）
    /// </remarks>
    public class ResponseBindingTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ResponseBindingTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-445.1

        /// <summary>RT-445.1 ProtocolBinding が HTTP-Redirect でも、無くても、応答は POST の自動送信フォームで返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT44501_応答はProtocolBindingによらずPOSTで返す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-445.1",
                    "**SAML2 の要求の `ProtocolBinding` が HTTP-Redirect でも、無くても、IdP は `<Response>` を HTTP-POST の自動送信フォームで ACS へ返す**（リダイレクトで返さない）。"
                    + "`Audience` は SP の entityID、署名は XML の中に入る",
                    "**SAML Profiles §4.1.2 の手順 5 は、`<Response>` に HTTP-Redirect Binding を使うことを禁じる**（MUST NOT）。"
                    + "**§4.1.3.5 も、HTTP-POST と HTTP-Artifact だけを挙げる。**"
                    + "**以前は要求の `ProtocolBinding` に従い、無ければ HTTP-Redirect で返していた。**"
                    + "**HTTP-Redirect を求める要求も断らず、POST で返す**（#445 で決めた）。",
                    "SAML Profiles §4.1.2 / SAML Profiles §4.1.3.5 / #445");

                r.Note("**#399 の function の分析で見つけた**（適合性テストに SAML のプランは無い）。");

                string clientId = KnownClients.SeededClientId(KnownClients.TestClient_21);

                Assert.False(string.IsNullOrEmpty(clientId),
                    "前提: " + KnownClients.TestClient_21 + " の client_id が分かること（種データ）");

                string issuer = "http://" + clientId;

                r.Target("GET /saml2request（client_name=" + KnownClients.TestClient_21 + "。Issuer=http://＋client_id。ProtocolBinding は HTTP-Redirect と、無し）");

                foreach (KeyValuePair<string, string> c in new Dictionary<string, string>()
                {
                    { "ProtocolBinding=HTTP-Redirect", Saml2.BindingRedirect },
                    { "ProtocolBinding 無し", null }
                })
                {
                    r.Step("(" + c.Key + ") 署名した要求を Redirect Binding で送る");

                    string xml = Saml2.BuildAuthnRequest(Saml2.NewId(), issuer, Saml2.FormatUnspecified, c.Value);

                    HttpResponseMessage res = await client.GetAsync("/saml2request?" + Saml2.SignedRequestQuery(client, xml));

                    r.Verify(c.Key + " : **リダイレクトで返さない**（Location が無い）", res.Headers.Location == null,
                        "Location なし", res.Headers.Location == null ? "なし" : "**あり**（" + res.Headers.Location.ToString().Split('?')[0] + "）");

                    r.VerifyEqual(c.Key + " : HTTP 200（自動送信フォーム）", "200", ((int)res.StatusCode).ToString());

                    Dictionary<string, string> hidden = Html.HiddenInputs(await res.Content.ReadAsStringAsync());

                    r.Verify(c.Key + " : フォームに SAMLResponse が在る", hidden.ContainsKey("SAMLResponse"),
                        "在る", hidden.ContainsKey("SAMLResponse") ? "在る" : "**無い**");

                    Assert.True(hidden.ContainsKey("SAMLResponse"), "前提: 応答が返ること（" + c.Key + "）");

                    Saml2Response decoded = Saml2.ReadResponse(Saml2.FromPostValue(hidden["SAMLResponse"]));

                    Assert.NotNull(decoded);

                    r.VerifyEqual(c.Key + " : StatusCode", Saml2.StatusSuccess, decoded.StatusCode);
                    r.VerifyEqual(c.Key + " : Audience は、要求の Issuer（SP の entityID）", issuer, decoded.Audience ?? "（無い）");
                    r.Verify(c.Key + " : **署名は XML の中に在る**（POST Binding）", decoded.HasSignature,
                        "在る", decoded.HasSignature ? "在る" : "**無い**");
                }

                r.Done();
            }
        }

        #endregion
    }
}
