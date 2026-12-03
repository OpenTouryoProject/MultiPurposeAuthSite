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
//*  2026/11/30  玄人 幸道         根拠の節を、SAML Profiles §4.1.3.4・§4.1.3.5 に直した（原典で確かめた。#448）
//*  2026/11/30  玄人 幸道         RT-448.2・.3 を足した（確かめに通らない要求・続きの口。別モデルのレビュー。#448）
//*  2026/12/03  玄人 幸道         RT-448.1 で、預けた後は続きの口へ送られ、そこからサインインの画面へ送られることを確かめるようにした（#456）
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
    /// **いまは、確かめた要求を Cookie に預け、続きの口（`?saml2_resume=1`）へ送る**（#456 で、サインインの画面へ直に送るのをやめた）。
    /// **続きの口は、未サインインならサインインへ送り、戻り先を続きの口にする。**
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
                    "SAML Profiles §4.1.3.4・§4.1.3.5 / #448");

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
                string toResume = (posted.Headers.Location != null) ? posted.Headers.Location.ToString() : "";

                //  **預けた後は、サインインの画面ではなく続きの口へ送る**（#456。SP のサイトからの POST には認証 Cookie が付かないので、
                //  サインイン済みでもここに来る。続きの口へのトップレベルの GET には付く）。
                bool resumeFirst = toResume.Contains("saml2_resume") && !toResume.Contains("/Account/Login");

                r.Verify("続きの口へ送られる（#456）", resumeFirst,
                    "続きの口", resumeFirst ? "続きの口" : "**" + (int)posted.StatusCode + " " + toResume + "**");

                Assert.True(resumeFirst, "前提: 続きの口へ送られること");

                r.Step("(2') 未サインインのまま、続きの口へ進む");

                HttpResponseMessage resumedAnonymous = await browser.GetAsync(toResume);
                string location = (resumedAnonymous.Headers.Location != null) ? resumedAnonymous.Headers.Location.ToString() : "";

                bool toLogin = location.Contains("/Account/Login");

                r.Verify("サインインの画面へ送られる", toLogin,
                    "サインインの画面", toLogin ? "サインインの画面" : "**" + (int)resumedAnonymous.StatusCode + " " + location + "**");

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

        #region RT-448.2

        /// <summary>RT-448.2 未サインインで、確かめに通らない POST の要求を送ると、預けずに、サインインを求めずにエラーを返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT448_2_確かめに通らない未サインインのPOSTの要求は預けない(string targetKey)
        {
            using (IdPClient sp = await this.SignedInClientAsync(targetKey))
            using (IdPClient browser = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-448.2",
                    "未サインインで、署名が合わない POST の要求を送ると、預けずに、サインインを求めずにエラーを返す",
                    "**未サインインの POST の要求は、確かめてから預ける**（以前はクラスの `[Authorize]` が先に止めていた口で、"
                    + "**いまは未サインインの外から届く**）。**確かめに通らない要求は、預けず（Cookie を出さない）、"
                    + "サインインの画面へも送らない**（エラーの応答か、エラー画面）",
                    "SAML Profiles §4.1.3.5 / #448");

                r.Step("(1) 自己テストで署名した POST の要求を作り、署名の対象（ID）を書き換える");

                HttpResponseMessage started = await sp.StartSelfTestAsync("Saml2PostPostBinding", "normal");
                string form = await started.Content.ReadAsStringAsync();
                string action = Html.FormAttribute(form, "action");
                Dictionary<string, string> hidden = Html.HiddenInputs(form);

                Assert.True(hidden != null && hidden.ContainsKey("SAMLRequest"), "前提: 要求の自動送信フォームが返ること");

                string xml = Saml2.FromPostValue(hidden["SAMLRequest"]) ?? "";
                string tamperedXml = Regex.Replace(xml, "( ID=\")(?<id>[^\"]+)(\")", "${1}${id}x${3}");

                Assert.True(tamperedXml != xml, "前提: 要求の ID を書き換えられること");

                Dictionary<string, string> tampered = new Dictionary<string, string>(hidden);
                tampered["SAMLRequest"] = Saml2.ToPostValue(tamperedXml);

                r.Step("(2) 未サインインのブラウザで、その要求を IdP へ POST する");

                HttpResponseMessage posted = await browser.PostFormAsync(browser.ToLocalUrl(action), tampered);
                string location = (posted.Headers.Location != null) ? posted.Headers.Location.ToString() : "";

                bool toLogin = location.Contains("/Account/Login");

                r.Verify("サインインの画面へは送らない", !toLogin,
                    "送らない", toLogin ? "**送った**（" + location + "）" : (int)posted.StatusCode + " " + location);

                bool pended = HasSetCookie(posted, "saml2_pending_request");

                r.Verify("要求を預けない（Cookie を出さない）", !pended,
                    "出さない", pended ? "**出した**" : "出さない");

                Dictionary<string, string> responseHidden = Html.HiddenInputs(await posted.Content.ReadAsStringAsync());
                string status = (responseHidden != null && responseHidden.ContainsKey("SAMLResponse"))
                    ? (Saml2.ReadResponse(Saml2.FromPostValue(responseHidden["SAMLResponse"])).StatusCode ?? "（無い）")
                    : "（エラー画面）";

                r.Verify("成功の応答を返さない", !status.EndsWith(":Success"),
                    "エラーの応答かエラー画面", status);

                r.Done();
            }
        }

        #endregion

        #region RT-448.3

        /// <summary>RT-448.3 続きの口は、未サインインならサインインへ送り、預けた要求が無ければ応答しない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT448_3_続きの口は未サインインならサインインへ送り預けた要求が無ければ応答しない(string targetKey)
        {
            using (IdPClient anonymous = this.Client(targetKey))
            using (IdPClient signedIn = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-448.3",
                    "続きの口（?saml2_resume=1）は、未サインインならサインインへ送り、預けた要求が無ければ応答しない",
                    "**未サインインの GET は、従来の `[Authorize]` と同じくサインインへ送る**（戻り先に続きの口が残る）。"
                    + "**サインイン済みでも、預けた要求（Cookie）が無ければ、応答（`SAMLResponse`）を返さない**",
                    "#448");

                string resume = Saml2.RequestEndpointOf(anonymous) + "?saml2_resume=1";

                r.Target("GET " + resume);

                r.Step("(1) 未サインインで、続きの口へ GET する");

                HttpResponseMessage res = await anonymous.GetAsync(anonymous.ToLocalUrl(resume));
                string location = (res.Headers.Location != null) ? res.Headers.Location.ToString() : "";

                bool toLogin = location.Contains("/Account/Login") && Uri.UnescapeDataString(location).Contains("saml2_resume");

                r.Verify("サインインの画面へ送り、戻り先に続きの口が残る", toLogin,
                    "送る", toLogin ? "送った" : "**" + (int)res.StatusCode + " " + location + "**");

                r.Step("(2) サインイン済みで、預けた要求なしに、続きの口へ GET する");

                HttpResponseMessage none = await signedIn.GetAsync(signedIn.ToLocalUrl(resume));
                Dictionary<string, string> noneHidden = Html.HiddenInputs(await none.Content.ReadAsStringAsync());

                bool answered = noneHidden != null && noneHidden.ContainsKey("SAMLResponse");

                r.Verify("応答を返さない", !answered,
                    "返さない", answered ? "**返した**" : "返さない（" + (int)none.StatusCode + "）");

                r.Done();
            }
        }

        #endregion

        /// <summary>応答に、名前を含む Cookie を書く Set-Cookie が在るか</summary>
        /// <param name="res">応答</param>
        /// <param name="name">名前（の一部）</param>
        /// <returns>在るか</returns>
        private static bool HasSetCookie(HttpResponseMessage res, string name)
        {
            IEnumerable<string> values;

            if (!res.Headers.TryGetValues("Set-Cookie", out values))
            {
                return false;
            }

            foreach (string v in values)
            {
                if (v.Contains(name + "=") && !v.StartsWith(name + "=;") && !v.Contains(name + "=;"))
                {
                    return true;
                }
            }

            return false;
        }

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
