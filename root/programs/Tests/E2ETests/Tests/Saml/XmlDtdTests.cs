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
//* クラス名        ：XmlDtdTests
//* クラス日本語名  ：RT-529.2・.3 SAML2 の IdP・SP の役は、DTD を含む要求・応答を、500 にせず断る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/12  玄人 幸道         新規（Open棟梁 の部品の更新 OpenTouryo#789 で、DTD を含む XML を断るようになったことを測る。#529）
//**********************************************************************************

using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Saml</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Saml
{
    /// <summary>
    /// RT-529.2・.3 SAML2 の IdP の役（`/saml2request`）と SP の役（自己テスト・ID 連携の ACS）は、DTD を含む要求・応答を、500 にせず断る。
    /// </summary>
    /// <remarks>
    /// **Open棟梁 の部品の更新（OpenTouryo#789）で、SAML2 の検証（`SAML2Client.VerifyRequest`・`VerifyResponseWithReason`）は、
    /// 外から受けた XML を DTD を処理せずに読み、DTD を含む XML を、署名が正しくても断るようになった**（OpenTouryo#770。XML 爆弾・XXE）。
    /// **以前は DTD を処理して読んでいた。**
    ///
    /// **足す DTD は、どこからも参照しない内部の実体 1 つ**（害は無い。`Saml2XmlSigner.WithDoctype`）。
    /// **要素は変えないので、XML の中の署名はそのまま合う。** **DTD を足す前の同じ要求・応答が通ることを、対照として確かめる**
    /// （断った理由が DTD だと分かる）。
    ///
    /// | 口 | DTD を含むもの | 期待 |
    /// |---|---|---|
    /// | IdP の役の `/saml2request`（Redirect。SP の鍵でクエリを署名） | AuthnRequest | 500 にしない。Success の応答を返さない |
    /// | IdP の役の `/saml2request`（POST。自己テストが XML の中に署名した要求） | AuthnRequest | 同上 |
    /// | 自己テストの ACS（POST） | 応答 | 受けない。理由は「応答を読めなかった」（`Unreadable`） |
    /// | ID 連携の ACS（POST。RT-529.3） | 上流の応答 | 500 にしない。サインインしない |
    /// </remarks>
    public class XmlDtdTests : TargetTestBase
    {
        /// <summary>理由の表示：応答を読めなかった（`Saml2Unreadable`）</summary>
        private const string ReasonUnreadable = "応答を読めなかった。";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public XmlDtdTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-529.2 SAML2 の IdP・SP の役は、DTD を含む要求・応答を、500 にせず断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT529_2_SAML2のIdPとSPはDTDを含む要求と応答を断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-529.2",
                    "SAML2 の IdP の役（/saml2request の Redirect・POST）と SP の役（自己テストの ACS）は、DTD を含む要求・応答を、500 にせず断る。DTD を足す前の同じものは通る",
                    "**外から受けた XML の DTD を処理すると、実体の展開で資源を使い切らされる（XML 爆弾）、外部の実体を読まされる（XXE）。**"
                    + "**SAML の要求・応答に DTD は要らない**ので、署名が正しくても断る。"
                    + "**以前は、Open棟梁 の部品が DTD を処理して読んでいた**（OpenTouryo#770。OpenTouryo#789 で断るようになった）",
                    "#529");

                r.Target(client.Target.DisplayName + " /saml2request・/Account/AssertionConsumerService");

                #region IdP の役（Redirect）

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);
                string issuer = "http://" + reg.ClientId;

                r.Step("(1) 対照：IdP の役に、SP の鍵で署名した Redirect の要求を送る");

                string request = Saml2.BuildAuthnRequest(Saml2.NewId(), issuer, Saml2.FormatUnspecified, Saml2.BindingPost);

                string controlStatus = XmlDtdTests.StatusOf(
                    await client.GetAsync("/saml2request?" + Saml2.SignedRequestQuery(client, request)));

                r.VerifyEqual("Success の応答を返す", Saml2.StatusSuccess, controlStatus);

                Assert.Equal(Saml2.StatusSuccess, controlStatus);

                r.Step("(2) 同じ形の要求に DTD を足し、SP の鍵で署名して送る");

                await XmlDtdTests.VerifyRefusedAsync(r, await client.GetAsync("/saml2request?"
                    + Saml2.SignedRequestQuery(client, Saml2XmlSigner.WithDoctype(
                        Saml2.BuildAuthnRequest(Saml2.NewId(), issuer, Saml2.FormatUnspecified, Saml2.BindingPost)))));

                #endregion

                #region IdP の役（POST）

                r.Step("(3) 対照：自己テストの「POST & POST」が作った、XML の中に署名した POST の要求を送る");

                SelfTestRequest post = await XmlDtdTests.SelfTestPostRequestAsync(client);

                string postStatus = XmlDtdTests.StatusOf(
                    await client.PostFormAsync(post.Action, post.Form));

                r.VerifyEqual("Success の応答を返す", Saml2.StatusSuccess, postStatus);

                Assert.Equal(Saml2.StatusSuccess, postStatus);

                r.Step("(4) 自己テストが作った POST の要求に DTD を足して送る（XML の中の署名は合ったまま）");

                SelfTestRequest post2 = await XmlDtdTests.SelfTestPostRequestAsync(client);
                Dictionary<string, string> dtdForm = new Dictionary<string, string>(post2.Form);
                dtdForm["SAMLRequest"] = Saml2.ToPostValue(Saml2XmlSigner.WithDoctype(post2.Xml));

                await XmlDtdTests.VerifyRefusedAsync(r, await client.PostFormAsync(post2.Action, dtdForm));

                #endregion

                #region SP の役（自己テストの ACS）

                r.Step("(5) 対照：自己テストの ACS に、IdP の POST の応答をそのまま渡す");

                SelfTestResponse res = await XmlDtdTests.SelfTestPostResponseAsync(client);
                string okHtml = await XmlDtdTests.PostToSelfTestAcsAsync(client, res, res.Xml);

                bool normal = okHtml.Contains("NORMAL_END") && !okHtml.Contains("ABNORMAL_END");

                r.Verify("受ける（NORMAL_END）", normal, "NORMAL_END", normal ? "NORMAL_END" : "**受けない**");

                Assert.True(normal, "前提: 自己テストの ACS が IdP の応答を受けること");

                r.Step("(6) 自己テストの ACS に、IdP の POST の応答に DTD を足して渡す（XML の中の署名は合ったまま）");

                SelfTestResponse res2 = await XmlDtdTests.SelfTestPostResponseAsync(client);
                string dtdHtml = await XmlDtdTests.PostToSelfTestAcsAsync(client, res2, Saml2XmlSigner.WithDoctype(res2.Xml));

                r.Verify("受けない（ABNORMAL_END）", dtdHtml.Contains("ABNORMAL_END"),
                    "ABNORMAL_END", dtdHtml.Contains("ABNORMAL_END") ? "ABNORMAL_END"
                        : (dtdHtml.Contains("NORMAL_END") ? "**NORMAL_END**" : "判定が無い（エラー画面など）"));

                r.Verify("理由は「応答を読めなかった」（Unreadable。署名の不正ではない）", dtdHtml.Contains(XmlDtdTests.ReasonUnreadable),
                    XmlDtdTests.ReasonUnreadable, dtdHtml.Contains(XmlDtdTests.ReasonUnreadable) ? XmlDtdTests.ReasonUnreadable : "**理由が違う**");

                #endregion

                r.Done();
            }
        }

        /// <summary>RT-529.3 ID 連携の ACS は、DTD を含む上流の応答で、500 にせずサインインしない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT529_3_ID連携のACSはDTDを含む応答でサインインしない(string targetKey)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                string upstream = await Saml2Federation.SkipIfNotAvailableAsync(probe);

                TestReport r = this.Report("RT-529.3",
                    "ID 連携の ACS は、DTD を含む上流の応答で、500 にせずサインインしない。DTD を足す前の同じ応答ではサインインする",
                    "**RT-529.2 と同じ理由で、SP の役は DTD を含む応答を、署名が正しくても断る。**"
                    + "**以前は、Open棟梁 の部品が DTD を処理して読んでいた**（OpenTouryo#770。OpenTouryo#789 で断るようになった）。"
                    + "**理由（Unreadable）は操作ログにだけ出る**ので、画面に理由を出す自己テストの ACS（RT-529.2）で理由を測り、ここではサインインしないことを測る",
                    "#529");

                r.Target(probe.Target.DisplayName + " POST " + Saml2Federation.AcsActionPath + " ← 上流 " + upstream);

                r.Step("(1) 対照：上流の POST の応答を、そのまま渡す");

                bool fedOk = await this.FederateByPostAsync(r, targetKey, upstream, xml => xml);

                r.Verify("サインインする", fedOk, "サインインする", fedOk ? "サインインした" : "**サインインしない**");

                Assert.True(fedOk, "前提: 上流の応答でサインインできること");

                r.Step("(2) 上流の POST の応答に DTD を足して渡す（XML の中の署名は合ったまま）");

                bool fedDtd = await this.FederateByPostAsync(r, targetKey, upstream, xml => Saml2XmlSigner.WithDoctype(xml));

                r.Verify("サインインしない", !fedDtd, "サインインしない", fedDtd ? "**サインインした**" : "サインインしない");

                r.Done();
            }
        }

        #region IdP の役

        /// <summary>IdP の応答が、500 でなく、Success の応答を返していないことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="res">IdP の応答</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **断り方（Requester のエラー応答か、SP へ返さないエラー画面か）は記録だけにする**（観測）。
        /// 要求を読めないので、応答の宛先（登録の ACS）も決まらないことがある。
        /// </remarks>
        private static async Task VerifyRefusedAsync(TestReport r, HttpResponseMessage res)
        {
            int status = (int)res.StatusCode;

            r.Verify("500 にしない", status != 500, "500 でない", (status == 500) ? "**500**" : "HTTP " + status);

            string body = WebUtility.HtmlDecode(await res.Content.ReadAsStringAsync());
            Dictionary<string, string> hidden = Html.HiddenInputs(body);
            string statusCode = hidden.ContainsKey("SAMLResponse")
                ? (Saml2.ReadResponse(Saml2.FromPostValue(hidden["SAMLResponse"]))?.StatusCode ?? "（読めない）")
                : null;

            r.Verify("Success の応答を返さない", statusCode != Saml2.StatusSuccess,
                "Success でない", (statusCode == Saml2.StatusSuccess) ? "**Success**" : (statusCode ?? "応答を返さない"));

            r.Observe("断り方", (statusCode != null) ? "SP へエラー応答（" + statusCode + "）"
                : (body.Contains("エラーが発生しました") ? "エラー画面（SP へ返さない）" : "HTTP " + status));
        }

        /// <summary>IdP の応答（自動送信フォーム）の StatusCode を読む</summary>
        /// <param name="res">IdP の応答</param>
        /// <returns>StatusCode（応答が無ければ空）</returns>
        private static string StatusOf(HttpResponseMessage res)
        {
            string body = res.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            Dictionary<string, string> hidden = Html.HiddenInputs(body);

            if (!hidden.ContainsKey("SAMLResponse"))
            {
                return "";
            }

            Saml2Response decoded = Saml2.ReadResponse(Saml2.FromPostValue(hidden["SAMLResponse"]));

            return (decoded == null) ? "" : decoded.StatusCode;
        }

        /// <summary>自己テストの「POST &amp; POST」で、SP の鍵で署名した POST の要求を得る（IdP へは送らない）</summary>
        private static async Task<SelfTestRequest> SelfTestPostRequestAsync(IdPClient client)
        {
            HttpResponseMessage started = await client.StartSelfTestAsync("Saml2PostPostBinding", "normal");
            string form = await started.Content.ReadAsStringAsync();
            Dictionary<string, string> hidden = Html.HiddenInputs(form);

            Assert.True(hidden != null && hidden.ContainsKey("SAMLRequest"), "前提: 要求の自動送信フォームが返ること");

            return new SelfTestRequest()
            {
                Action = client.ToLocalUrl(Html.FormAttribute(form, "action")),
                Form = hidden,
                Xml = Saml2.FromPostValue(hidden["SAMLRequest"])
            };
        }

        /// <summary>自己テストの POST の要求</summary>
        private sealed class SelfTestRequest
        {
            /// <summary>送り先（IdP の口）</summary>
            public string Action { get; set; }

            /// <summary>フォーム</summary>
            public Dictionary<string, string> Form { get; set; }

            /// <summary>要求の XML</summary>
            public string Xml { get; set; }
        }

        #endregion

        #region SP の役（自己テストの ACS）

        /// <summary>自己テストの「POST &amp; POST」で、IdP の POST の応答を得る（ACS へは渡さない）</summary>
        private static async Task<SelfTestResponse> SelfTestPostResponseAsync(IdPClient client)
        {
            SelfTestRequest req = await XmlDtdTests.SelfTestPostRequestAsync(client);

            HttpResponseMessage idp = await client.PostFormAsync(req.Action, req.Form);

            string responseForm = await idp.Content.ReadAsStringAsync();
            Dictionary<string, string> responseHidden = Html.HiddenInputs(responseForm);

            Assert.True(responseHidden != null && responseHidden.ContainsKey("SAMLResponse"), "前提: IdP が POST の応答を返すこと");

            return new SelfTestResponse()
            {
                AcsUrl = client.ToLocalUrl(Html.FormAttribute(responseForm, "action")),
                Form = responseHidden,
                Xml = Saml2.FromPostValue(responseHidden["SAMLResponse"])
            };
        }

        /// <summary>自己テストの ACS へ、応答を POST で渡し、画面を返す</summary>
        private static async Task<string> PostToSelfTestAcsAsync(IdPClient client, SelfTestResponse res, string xml)
        {
            Dictionary<string, string> form = new Dictionary<string, string>(res.Form);
            form["SAMLResponse"] = Saml2.ToPostValue(xml);

            HttpResponseMessage acs = await client.PostFormAsync(res.AcsUrl, form);

            //  **net10.0 版の Razor は非 ASCII を数値文字参照で出す**ので、戻してから判定する（WebSsoBindingTests と同じ）。
            return WebUtility.HtmlDecode(await acs.Content.ReadAsStringAsync());
        }

        /// <summary>自己テストの POST の応答</summary>
        private sealed class SelfTestResponse
        {
            /// <summary>ACS の URL</summary>
            public string AcsUrl { get; set; }

            /// <summary>フォーム（SAMLResponse・RelayState）</summary>
            public Dictionary<string, string> Form { get; set; }

            /// <summary>応答の XML</summary>
            public string Xml { get; set; }
        }

        #endregion

        #region SP の役（ID 連携の ACS）

        /// <summary>新しいブラウザで ID 連携を始め、上流の POST の応答を書き換えて ACS へ POST し、サインインしたかを返す</summary>
        /// <param name="r">TestReport（500 になっていないかを確かめる）</param>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstream">上流のオリジン</param>
        /// <param name="transform">応答の XML を書き換える</param>
        /// <returns>サインインしたか</returns>
        private async Task<bool> FederateByPostAsync(
            TestReport r, string targetKey, string upstream, System.Func<string, string> transform)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                Assert.True(await IdFederation.SignInUpstreamAsync(client, upstream), "前提: 上流にサインインできること");

                Saml2FederationResult fed = await Saml2Federation.StartAsync(client);

                Assert.False(string.IsNullOrEmpty(fed.SsoUrl), "前提: 上流へ送られること");

                fed = await Saml2Federation.FollowSsoAsync(client, fed.SsoUrl, fed, false);

                Assert.True(fed.AcsForm != null && fed.AcsForm.ContainsKey("SAMLResponse"), "前提: 上流が POST の応答を返すこと");

                Dictionary<string, string> form = new Dictionary<string, string>(fed.AcsForm);
                form["SAMLResponse"] = Saml2.ToPostValue(transform(Saml2.FromPostValue(fed.AcsForm["SAMLResponse"])));

                HttpResponseMessage acs = await client.PostFormAsync(fed.AcsUrl, form);
                int status = (int)acs.StatusCode;

                r.Verify("ACS が 500 にしない", status != 500, "500 でない", (status == 500) ? "**500**" : "HTTP " + status);

                return await Saml2Federation.IsSignedInAsync(client);
            }
        }

        #endregion
    }
}
