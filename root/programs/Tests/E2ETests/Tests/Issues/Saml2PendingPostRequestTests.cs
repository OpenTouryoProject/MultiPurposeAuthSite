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
//* クラス名        ：Saml2PendingPostRequestTests
//* クラス日本語名  ：RT-448 未サインインで受けた SAML2 の POST の要求で、サインインの後に SSO を続ける
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/30  玄人 幸道         新規（#448）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-448 未サインインの利用者に HTTP-POST Binding で届いた `AuthnRequest` で、サインインの後に SSO を続ける。
    /// </summary>
    /// <remarks>
    /// **以前は、未サインインならクラスの `[Authorize]` がサインインの画面へ送り、戻り先（パスとクエリ）に
    /// 本文の `SAMLRequest` が残らず、サインインの後に要求が消えていた**（#448）。
    /// **いまは、確かめた要求を Cookie に預け、戻り先を続きの口（`?saml2_resume=1`）にする。**
    ///
    /// **要求は、自己テストの「POST & POST」のボタンで作る**（SP の鍵で署名した、本物の要求）。
    /// **作ったブラウザとは別の、未サインインのブラウザで IdP へ送る。**
    /// </remarks>
    public class Saml2PendingPostRequestTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public Saml2PendingPostRequestTests(ITestOutputHelper output) : base(output) { }

        #region RT-448.1

        /// <summary>RT-448.1 未サインインで POST の要求を送ると、サインインの後に、その要求への応答が返る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT448_1_未サインインのPOSTの要求でサインインの後にSSOが続く(string targetKey)
        {
            using (IdPClient sp = await this.SignedInClientAsync(targetKey))
            using (IdPClient browser = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-448.1",
                    "未サインインの利用者に HTTP-POST Binding で届いた AuthnRequest で、サインインの後に SSO が続く",
                    "**POST の要求は本文に在り、サインインの戻り先（パスとクエリ）に残らない。**"
                    + "**以前は、サインインの後に要求が消え、SSO が続かなかった。**"
                    + "**確かめた要求を預け、サインインの後に、その要求（`InResponseTo` が要求の `ID`）への応答を返す。**"
                    + "**預けた要求は 1 回だけ使う**",
                    "SAML Profiles §4.1.3.1・§4.1.4.3 / #448");

                r.Target(browser.Target.DisplayName + " POST " + "（Saml2Request）");

                r.Step("(1) 自己テストで、署名した POST の要求を作る（サインイン済みのブラウザ）");

                HttpResponseMessage started = await sp.StartSelfTestAsync("Saml2PostPostBinding", "normal");
                string form = await started.Content.ReadAsStringAsync();
                string action = Html.FormAttribute(form, "action");
                Dictionary<string, string> hidden = Html.HiddenInputs(form);

                bool hasRequest = hidden != null && hidden.ContainsKey("SAMLRequest");

                r.Verify("前提：要求の自動送信フォームが返る", hasRequest,
                    "返る", hasRequest ? "返った" : "**返らない**");

                Assert.True(hasRequest, "前提: 要求の自動送信フォームが返ること");

                Match idMatch = Regex.Match(Saml2.FromPostValue(hidden["SAMLRequest"]) ?? "", "\\sID=\"(?<id>[^\"]+)\"");

                Assert.True(idMatch.Success, "前提: 要求の ID を読めること");

                string requestId = idMatch.Groups["id"].Value;

                r.Step("(2) 未サインインのブラウザで、その要求を IdP へ POST する");

                HttpResponseMessage posted = await browser.PostFormAsync(browser.ToLocalUrl(action), hidden);
                string location = (posted.Headers.Location != null) ? posted.Headers.Location.ToString() : "";

                bool toLogin = location.Contains("/Account/Login");

                r.Verify("サインインの画面へ送られる", toLogin,
                    "サインインの画面", toLogin ? "サインインの画面" : "**" + (int)posted.StatusCode + " " + location + "**");

                Assert.True(toLogin, "前提: サインインの画面へ送られること");

                string returnUrl = ReturnUrlOf(location);

                bool resumes = returnUrl.Contains("saml2_resume");

                r.Verify("戻り先が、預けた要求で続ける口", resumes,
                    "続きの口", resumes ? "続きの口" : "**" + returnUrl + "**（要求が戻り先に残らない）");

                Assert.True(resumes, "前提: 戻り先が続きの口であること");

                r.Step("(3) サインインして、戻り先へ進む");

                await browser.SignInAsync();

                HttpResponseMessage resumed = await browser.GetAsync(returnUrl);
                string responseForm = await resumed.Content.ReadAsStringAsync();
                Dictionary<string, string> responseHidden = Html.HiddenInputs(responseForm);

                bool hasResponse = responseHidden != null && responseHidden.ContainsKey("SAMLResponse");

                r.Verify("SP の ACS への応答（POST の自動送信フォーム）が返る", hasResponse,
                    "返る", hasResponse ? "返った" : "**返らない**（" + (int)resumed.StatusCode + "）");

                Assert.True(hasResponse, "前提: 応答が返ること");

                Saml2Response response = Saml2.ReadResponse(Saml2.FromPostValue(responseHidden["SAMLResponse"]));

                r.VerifyEqual("応答の InResponseTo が、預けた要求の ID", requestId, response.InResponseTo);

                r.Verify("応答の StatusCode が Success", (response.StatusCode ?? "").EndsWith(":Success"),
                    "Success", response.StatusCode ?? "（無い）");

                r.VerifyEqual("RelayState が、要求の RelayState",
                    hidden.ContainsKey("RelayState") ? hidden["RelayState"] : "",
                    responseHidden.ContainsKey("RelayState") ? responseHidden["RelayState"] : "");

                r.Step("(4) もう一度、続きの口へ進む（預けた要求は 1 回だけ）");

                HttpResponseMessage again = await browser.GetAsync(returnUrl);
                Dictionary<string, string> againHidden = Html.HiddenInputs(await again.Content.ReadAsStringAsync());

                bool answeredAgain = againHidden != null && againHidden.ContainsKey("SAMLResponse");

                r.Verify("2 回目は応答を返さない", !answeredAgain,
                    "返さない", answeredAgain ? "**返した**" : "返さない");

                r.Done();
            }
        }

        #endregion

        /// <summary>サインインの画面の URL から、ReturnUrl を取り出す</summary>
        /// <param name="location">サインインの画面の URL</param>
        /// <returns>ReturnUrl（無ければ空）</returns>
        private static string ReturnUrlOf(string location)
        {
            Match m = Regex.Match(location, "[?&]ReturnUrl=(?<v>[^&]*)", RegexOptions.IgnoreCase);

            return m.Success ? Uri.UnescapeDataString(m.Groups["v"].Value.Replace("+", " ")) : "";
        }
    }
}
