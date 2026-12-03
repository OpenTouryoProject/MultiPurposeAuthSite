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
//* クラス名        ：Saml2MultipleAcsUrlTests
//* クラス日本語名  ：RT-463 SAML2 の SP は ACS URL を複数登録できる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/04  玄人 幸道         新規（#463）
//**********************************************************************************

using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-463. **SAML2 の SP は、ACS URL（`redirect_uri_saml`）を複数（空白区切り）登録できる。**
    /// </summary>
    /// <remarks>
    /// **以前は 1 本だけだった**（OIDC の `redirect_uri_code` は #306 で n 件にした）。
    /// **返す先は、従来どおり登録値だけ**（#276）。要求の `AssertionConsumerServiceURL` は、登録値との照合にしか使わない。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-463.1`** | **要求の ACS URL が 2 件目と完全一致すれば、2 件目へ `Success` を返す** |
    /// | **`RT-463.2`** | **要求に ACS URL が無ければ、1 件目（既定）へ返す。1 件目は 512 文字を超える**（列を 2000 文字に広げたことを、3 方言で測る） |
    /// | **`RT-463.3`** | **要求の ACS URL がどの登録値とも違えば、1 件目へ `Requester` を返し、要求の URL へは返さない** |
    /// | **`RT-463.4`** | **2 件目と大文字小文字だけ違う ACS URL も、一致としない**（完全一致で照合する） |
    ///
    /// - 要求は `TestClient_51` の鍵（`TestClient` と同じ）で署名して送る（`Saml2.SignedRequestQuery`。#400）
    /// - **1 本だけの登録の振る舞い**（一致・省略・不一致）は、`SA-5.1` と既存の SAML のテストが測る
    /// </remarks>
    public class Saml2MultipleAcsUrlTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public Saml2MultipleAcsUrlTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-463.1

        /// <summary>RT-463.1 要求の ACS URL が 2 件目と一致すれば、2 件目へ返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46301_要求のACSURLが2件目と一致すれば2件目へ返す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-463.1",
                    "**ACS URL を 2 件登録した SP の要求で、ACS URL が 2 件目と完全一致すれば、2 件目へ Success を返す**",
                    "**SP は複数の ACS を持てる**（SAML Metadata 2.0 §2.4.4 の AssertionConsumerService は IndexedEndpointType）。"
                    + "**要求の AssertionConsumerServiceURL は、SP の登録と照らして確かめる**（SAML Core 2.0 §3.4.1）。"
                    + "**以前は 1 本しか登録できず、同じ SP を別のホスト名（localhost と 127.0.0.1 など）で使えなかった。**",
                    "SAML Core 2.0 §3.4.1 / SAML Metadata 2.0 §2.4.4 / #463");

                Saml2Response decoded = await this.SendAsync(r, client, KnownClients.Saml2AcsUrl51Second, "2 件目の ACS URL");

                r.VerifyEqual("StatusCode", Saml2.StatusSuccess, decoded.StatusCode);
                r.VerifyEqual("Destination（応答の宛先）は 2 件目", KnownClients.Saml2AcsUrl51Second, decoded.Destination ?? "（無い）");
                r.VerifyEqual("Recipient は 2 件目", KnownClients.Saml2AcsUrl51Second, decoded.Recipient ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region RT-463.2

        /// <summary>RT-463.2 要求に ACS URL が無ければ、1 件目（既定）へ返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46302_要求にACSURLが無ければ1件目へ返す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-463.2",
                    "**ACS URL を 2 件登録した SP の要求に ACS URL が無ければ、1 件目（既定）へ Success を返す。1 件目は 512 文字を超えても切れない**",
                    "**要求が ACS を指さなければ、IdP は要求者に結び付いた既定の場所へ返す**（SAML Core 2.0 §3.4.1 の AssertionConsumerServiceIndex）。"
                    + "**既定を示す印（isDefault）が無ければ、既定は並びの先頭**（SAML Metadata 2.0 §2.2.3）なので、**登録の先頭を既定とする**（#463）。"
                    + "**1 件目を 512 文字を超える URL にし、列を 2000 文字に広げたことを、3 方言で測る。**",
                    "SAML Core 2.0 §3.4.1 / SAML Metadata 2.0 §2.2.3 / #463");

                Saml2Response decoded = await this.SendAsync(r, client, null, "ACS URL を入れない");

                r.VerifyEqual("StatusCode", Saml2.StatusSuccess, decoded.StatusCode);
                r.VerifyEqual("Destination（応答の宛先）は 1 件目", KnownClients.Saml2AcsUrl51First, decoded.Destination ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region RT-463.3・RT-463.4

        /// <summary>RT-463.3 要求の ACS URL がどの登録値とも違えば、1 件目へ Requester を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46303_要求のACSURLがどれとも違えば1件目へRequester(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-463.3",
                    "**ACS URL を 2 件登録した SP の要求で、ACS URL がどの登録値とも違えば、1 件目へ Requester を返し、要求の URL へは返さない**",
                    "**要求に書かれた ACS URL をそのまま使うと、任意の URL へアサーションを飛ばせる**（#276）。"
                    + "**n 件にしても、返す先は登録値だけ。**",
                    "SAML Core 2.0 §3.4.1 / SAML Core 3.2.1 / #276 / #463");

                await this.VerifyRequesterAsync(r, client, "https://attacker.e2e.example/acs", "どの登録値とも違う ACS URL");

                r.Done();
            }
        }

        /// <summary>RT-463.4 要求の ACS URL が登録値と大文字小文字だけ違っても、一致としない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT46304_大文字小文字だけ違うACSURLは一致としない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-463.4",
                    "**要求の ACS URL が 2 件目と大文字小文字だけ違えば、一致とせず、1 件目へ Requester を返す**",
                    "**照合は登録値との完全一致**（序数。前方一致・大文字小文字を無視した比較にしない。#463）。"
                    + "**n 件のどれかと比べる形にしても、比べ方は 1 本のときと変えない。**",
                    "SAML Core 2.0 §3.4.1 / #463");

                await this.VerifyRequesterAsync(r, client, "https://saml.e2e.example/ACS-B", "2 件目と大文字小文字だけ違う ACS URL");

                r.Done();
            }
        }

        /// <summary>1 件目へ Requester が返り、Assertion を含まないことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="acsUrl">要求に入れる ACS URL</param>
        /// <param name="label">要求の説明</param>
        /// <returns>Task</returns>
        private async Task VerifyRequesterAsync(TestReport r, IdPClient client, string acsUrl, string label)
        {
            Saml2Response decoded = await this.SendAsync(r, client, acsUrl, label);

            r.VerifyEqual("StatusCode", Saml2.StatusRequester, decoded.StatusCode);
            r.VerifyEqual("Destination（応答の宛先）は 1 件目", KnownClients.Saml2AcsUrl51First, decoded.Destination ?? "（無い）");
            r.Verify("エラー応答に Assertion を入れない", !decoded.HasAssertion,
                "入れない", decoded.HasAssertion ? "**入っている**" : "入れていない");
        }

        #endregion

        #region 部品

        /// <summary>TestClient_51 の要求を署名して送り、POST の応答を読む</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="acsUrl">要求に入れる ACS URL（null なら入れない）</param>
        /// <param name="label">要求の説明</param>
        /// <returns>読んだ応答</returns>
        private async Task<Saml2Response> SendAsync(TestReport r, IdPClient client, string acsUrl, string label)
        {
            string clientId = KnownClients.SeededClientId(KnownClients.TestClient_51);

            Assert.False(string.IsNullOrEmpty(clientId),
                "前提: " + KnownClients.TestClient_51 + " の client_id が分かること（種データ）");

            r.Target("GET /saml2request（client_name=" + KnownClients.TestClient_51 + "。" + label + "。POST Binding で受ける）");

            string xml = Saml2.BuildAuthnRequest(
                Saml2.NewId(), "http://" + clientId,
                Saml2.FormatUnspecified, Saml2.BindingPost,
                acsUrl: acsUrl);

            HttpResponseMessage res = await client.GetAsync("/saml2request?" + Saml2.SignedRequestQuery(client, xml));

            r.VerifyEqual("HTTP 200（自動送信フォーム）", "200", ((int)res.StatusCode).ToString());

            string form = await res.Content.ReadAsStringAsync();
            Dictionary<string, string> hidden = Html.HiddenInputs(form);

            Assert.True(hidden.ContainsKey("SAMLResponse") && !string.IsNullOrEmpty(hidden["SAMLResponse"]),
                "前提: 応答が返ること（空のフォームでないこと）");

            Saml2Response decoded = Saml2.ReadResponse(Saml2.FromPostValue(hidden["SAMLResponse"]));

            Assert.NotNull(decoded);

            // **返す先（フォームの action）は、応答の Destination と同じ登録値である。**
            r.VerifyEqual("フォームの action と Destination が同じ", decoded.Destination ?? "（無い）",
                Html.FormAttribute(form, "action") ?? "（無い）");

            return decoded;
        }

        #endregion
    }
}
