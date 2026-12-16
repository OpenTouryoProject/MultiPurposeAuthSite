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
//* クラス名        ：AcsRedirectResponseTests
//* クラス日本語名  ：RT-450 SP の役の ACS が、Redirect Binding の応答（GET）を確かめる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/01  玄人 幸道         新規（#450）
//*  2026/12/03  玄人 幸道         RT-453.2（NotBefore が未来の応答を断り、理由を出す）を足した（#453）
//*  2026/12/13  玄人 幸道         RT-539.1（署名した応答の Destination が違う・無い応答を断り、理由を出す。OpenTouryo#792）を足した（#539）
//*  2026/12/16  玄人 幸道         RT-573.1（bearer でない Assertion・評価できない条件の付いた Assertion を断り、理由を出す。OpenTouryo#798）を足した（#573）
//**********************************************************************************

using System;
using System.Collections.Generic;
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
    /// RT-450 SP の役の ACS（自己テスト・ID 連携）が、HTTP-Redirect Binding の応答（GET）を確かめる。
    /// </summary>
    /// <remarks>
    /// **#445 から、IdP は応答を POST だけで返す**ので、**ACS の GET の分岐（署名の対象は受け取ったままのクエリ。#294）は、
    /// 本物の IdP では通らなくなった**（外部の上流が Redirect で返すときのために残っている）。
    ///
    /// **本物の POST の応答から、Redirect の応答を作り直して GET で渡す**（`Saml2.ToSignedRedirectResponseQuery`）。
    /// XML の中の署名を外し、**その応答を出した IdP の鍵でクエリを署名する**（自己テストはこの配備の鍵、ID 連携は上流のコンテナの鍵）。
    ///
    /// | 渡すもの | 期待 |
    /// |---|---|
    /// | 正しく署名した応答 | 受け付ける |
    /// | 署名の後に `RelayState` を書き換えた／`SAMLResponse` を別の応答に替えた／`Signature` を壊した | 受けない（署名が合わない） |
    /// | 別の開始の応答を、正しく署名して渡す | 受けない（`InResponseTo` が合わない。POST の応答と同じ照合が効く） |
    /// | `NotBefore` を未来にして、正しく署名して渡す（RT-453.2） | 受けない。理由に `NotBefore` を出す（OpenTouryo#733） |
    /// | `Destination` を別の ACS にする・外して、正しく署名して渡す（RT-539.1） | 受けない。理由に `Destination` を出す（OpenTouryo#792） |
    /// | 照合する `SubjectConfirmation` を holder-of-key にする・`Conditions` に評価できない条件を足して、正しく署名して渡す（RT-573.1） | 受けない。理由に、bearer でないこと・評価できない条件を出す（OpenTouryo#798） |
    /// </remarks>
    public class AcsRedirectResponseTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AcsRedirectResponseTests(ITestOutputHelper output) : base(output) { }

        #region RT-450.1 自己テストの ACS

        /// <summary>RT-450.1 自己テストの ACS が、Redirect の応答を確かめる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT450_1_自己テストのACSがRedirectの応答を確かめる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            using (X509Certificate2 cert = Saml2.LoadIdPCertificate(client))
            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                TestReport r = this.Report("RT-450.1",
                    "自己テストの ACS が、Redirect Binding の応答（GET）を確かめる",
                    "**ACS の GET の分岐は、受け取ったままのクエリを署名の対象にする**（#294）。"
                    + "**#445 から IdP が応答を POST だけで返すので、本物の POST の応答から Redirect の応答を作り直して渡す。**"
                    + "正しく署名したものは受け、署名の後の書き換えと、別の開始の応答（`InResponseTo` が違う）は受けない",
                    "SAML Bindings §3.4.4.1・SAML Profiles §4.1.4.3 / #450");

                r.Target(client.Target.DisplayName + " GET /Account/AssertionConsumerService");

                r.Step("(1) 正しく署名した Redirect の応答を渡す");

                SelfTestResponse ok = await SelfTestPostResponseAsync(client);
                string okHtml = await GetHtmlAsync(client,
                    ok.AcsUrl, Saml2.ToSignedRedirectResponseQuery(ok.Xml, rsa, ok.RelayState));

                bool accepted = IsNormal(okHtml) && okHtml.Contains("✓ 検証できた")
                    && okHtml.Contains("✓ 送った要求の ID と一致") && okHtml.Contains("送った state と一致");

                r.Verify("受け付ける（署名・InResponseTo・RelayState が通り、NORMAL_END）", accepted,
                    "受け付ける", accepted ? "受け付けた" : "**受け付けない**（" + Judge(okHtml) + "）");

                Assert.True(accepted, "前提: 正しく署名した Redirect の応答を受け付けること");

                r.Step("(2) 署名の後に RelayState を書き換える");

                SelfTestResponse a = await SelfTestPostResponseAsync(client);
                string query = Saml2.ToSignedRedirectResponseQuery(a.Xml, rsa, a.RelayState);
                string tamperedRelayState = Saml2.ReplaceQueryValue(query, "RelayState", a.RelayState + "x");

                string relayHtml = await GetHtmlAsync(client, a.AcsUrl, tamperedRelayState);

                r.Verify("受けない（署名が合わない）", !IsNormal(relayHtml) && !relayHtml.Contains("✓ 検証できた"), "受けない",
                    relayHtml.Contains("✓ 検証できた") ? "**署名が通った**（" + Judge(relayHtml) + "）" : Judge(relayHtml));

                r.Step("(3) 署名の後に SAMLResponse を別の応答に替える");

                SelfTestResponse other = await SelfTestPostResponseAsync(client);
                SelfTestResponse b = await SelfTestPostResponseAsync(client);
                string otherValue = Saml2.QueryValue(
                    Saml2.ToSignedRedirectResponseQuery(other.Xml, rsa, other.RelayState), "SAMLResponse");
                string swapped = Saml2.ReplaceQueryValue(
                    Saml2.ToSignedRedirectResponseQuery(b.Xml, rsa, b.RelayState), "SAMLResponse", otherValue);

                string swappedHtml = await GetHtmlAsync(client, b.AcsUrl, swapped);

                r.Verify("受けない（署名が合わない）", !IsNormal(swappedHtml) && !swappedHtml.Contains("✓ 検証できた"), "受けない",
                    swappedHtml.Contains("✓ 検証できた") ? "**署名が通った**（" + Judge(swappedHtml) + "）" : Judge(swappedHtml));

                r.Step("(4) Signature を壊す");

                SelfTestResponse c = await SelfTestPostResponseAsync(client);
                string signed = Saml2.ToSignedRedirectResponseQuery(c.Xml, rsa, c.RelayState);
                string brokenSignature = Saml2.ReplaceQueryValue(signed, "Signature",
                    Flip(Saml2.QueryValue(signed, "Signature")));

                string brokenHtml = await GetHtmlAsync(client, c.AcsUrl, brokenSignature);

                r.Verify("受けない（署名が合わない）", !IsNormal(brokenHtml) && !brokenHtml.Contains("✓ 検証できた"), "受けない",
                    brokenHtml.Contains("✓ 検証できた") ? "**署名が通った**（" + Judge(brokenHtml) + "）" : Judge(brokenHtml));

                r.Step("(5) 別の開始の応答を、正しく署名して渡す（InResponseTo が違う）");

                SelfTestResponse older = await SelfTestPostResponseAsync(client);
                SelfTestResponse newer = await SelfTestPostResponseAsync(client);

                string mixedHtml = await GetHtmlAsync(client, newer.AcsUrl,
                    Saml2.ToSignedRedirectResponseQuery(older.Xml, rsa, newer.RelayState));

                //  **署名は通り、InResponseTo の照合で断る**（POST の応答と同じ照合が、GET の経路でも効く）。
                bool mismatch = !IsNormal(mixedHtml) && mixedHtml.Contains("✓ 検証できた")
                    && !mixedHtml.Contains("✓ 送った要求の ID と一致");

                r.Verify("受けない（InResponseTo が合わない）", mismatch,
                    "受けない", mismatch ? Judge(mixedHtml) : "**受け付けた**");

                r.Done();
            }
        }

        /// <summary>RT-453.2 自己テストの ACS が、NotBefore が未来の応答を断り、その理由を出す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT453_2_自己テストのACSがNotBeforeが未来の応答を断り理由を出す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            using (X509Certificate2 cert = Saml2.LoadIdPCertificate(client))
            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                TestReport r = this.Report("RT-453.2",
                    "自己テストの ACS が、NotBefore が未来の応答を断り、理由に NotBefore を出す",
                    "**OpenTouryo#733 から、Open棟梁 の SP 側の検証が NotBefore を確かめる**（理由 `NotYetValid`）。"
                    + "**以前は理由の表示に場合が無く、「署名が不正」と出していた**（断ることは同じ）。"
                    + "**IdP の鍵で署名し直した Redirect の応答**（RT-450 の足場）で、Conditions の NotBefore だけを 1 時間先にして渡す",
                    "SAML Core 2.5.1.2 / #453");

                r.Target(client.Target.DisplayName + " GET /Account/AssertionConsumerService");

                r.Step("(1) Conditions の NotBefore を 1 時間先にし、IdP の鍵で署名し直して渡す");

                SelfTestResponse res = await SelfTestPostResponseAsync(client);
                DateTime future = DateTime.UtcNow.AddHours(1);
                string xml = WithNotBefore(res.Xml, future);

                string html = await GetHtmlAsync(client,
                    res.AcsUrl, Saml2.ToSignedRedirectResponseQuery(xml, rsa, res.RelayState));

                r.Verify("受けない（ABNORMAL_END）", !IsNormal(html) && html.Contains("ABNORMAL_END"),
                    "ABNORMAL_END", Judge(html));

                string expected = "NotBefore=" + future.ToString("yyyy-MM-dd HH:mm:ss");

                r.Verify("**理由に、まだ始まっていないことと NotBefore の値を出す**（「署名が不正」ではない）",
                    html.Contains("まだ始まっていない") && html.Contains(expected) && !html.Contains("署名または XML（スキーマ）の検証で落ちた"),
                    "「まだ始まっていない」と " + expected,
                    html.Contains("署名または XML（スキーマ）の検証で落ちた") ? "**「署名が不正」の理由**"
                        : (html.Contains(expected) ? "理由が違う" : "**NotBefore の値が無い**"));

                r.Done();
            }
        }

        /// <summary>RT-539.1 自己テストの ACS が、署名した応答の Destination が違う・無い応答を断り、その理由を出す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT539_1_自己テストのACSがDestinationの違う応答を断り理由を出す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            using (X509Certificate2 cert = Saml2.LoadIdPCertificate(client))
            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                TestReport r = this.Report("RT-539.1",
                    "自己テストの ACS が、署名した応答の Destination が自分の ACS URL と違う・無い応答を断り、理由に Destination を出す",
                    "**署名したメッセージの受け手は、Destination が受けた場所と一致することを確かめる**（SAML Bindings §3.4.5.2・§3.5.5.2 の MUST）。"
                    + "**OpenTouryo#792 から、Open棟梁 の SP 側の検証が照合する**（理由 `DestinationMismatch`。無い・空も断る）。"
                    + "**理由の表示に場合が無いと、「署名が不正」と出る**。"
                    + "**IdP の鍵で署名し直した Redirect の応答**（RT-450 の足場）で、Response の Destination だけを替えて渡す",
                    "SAML Bindings §3.4.5.2 / OpenTouryo#792 / #539");

                r.Target(client.Target.DisplayName + " GET /Account/AssertionConsumerService");

                (string step, string what, Func<string, string> edit, string shown)[] cases = new (string, string, Func<string, string>, string)[]
                {
                    ("(1)", "Destination を別の SP の ACS にする",
                        xml => Saml2XmlSigner.WithDestination(xml, "https://other-sp.e2e.example/acs"), "https://other-sp.e2e.example/acs"),
                    ("(2)", "Destination を外す",
                        xml => Saml2XmlSigner.WithoutDestination(xml), "（無し）"),
                };

                foreach ((string step, string what, Func<string, string> edit, string shown) in cases)
                {
                    r.Step(step + " " + what + "。IdP の鍵で署名し直して渡す");

                    SelfTestResponse res = await SelfTestPostResponseAsync(client);
                    string html = await GetHtmlAsync(client,
                        res.AcsUrl, Saml2.ToSignedRedirectResponseQuery(edit(res.Xml), rsa, res.RelayState));

                    r.Verify(step + " 受けない（ABNORMAL_END）", !IsNormal(html) && html.Contains("ABNORMAL_END"),
                        "ABNORMAL_END", Judge(html));

                    bool reason = html.Contains("Destination が自分の ACS URL と違う、または無い")
                        && System.Net.WebUtility.HtmlDecode(html).Contains(shown)
                        && !html.Contains("署名または XML（スキーマ）の検証で落ちた");

                    r.Verify(step + " **理由に、Destination の違いと、受けた値を出す**（「署名が不正」ではない）", reason,
                        "Destination の違いと " + shown,
                        html.Contains("署名または XML（スキーマ）の検証で落ちた") ? "**「署名が不正」の理由**" : "理由が違う");
                }

                r.Done();
            }
        }

        /// <summary>RT-573.1 自己テストの ACS が、bearer でない Assertion・評価できない条件の付いた Assertion を断り、その理由を出す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT573_1_自己テストのACSがbearerでないAssertionや評価できない条件を断り理由を出す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            using (X509Certificate2 cert = Saml2.LoadIdPCertificate(client))
            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                TestReport r = this.Report("RT-573.1",
                    "自己テストの ACS が、照合する SubjectConfirmation が bearer でない Assertion・評価できない条件の付いた Assertion を断り、それぞれの理由を出す",
                    "**Web SSO の Assertion は bearer の確認を持つ**（SAML Profiles §4.1.4.2・§4.1.4.3）。"
                    + "**評価できない条件の付いた Assertion は Indeterminate で、拒否する**（SAML Core 2.5.1.1 の MUST）。"
                    + "**OpenTouryo#798 から、Open棟梁 の SP 側の検証が断る**（理由 `NotBearer`・`ConditionIndeterminate`）。"
                    + "**理由の表示に場合が無いと、「署名が不正」と出る**。"
                    + "**IdP の鍵で署名し直した Redirect の応答**（RT-450 の足場）で、Assertion だけを替えて渡す",
                    "SAML Profiles §4.1.4.3・SAML Core 2.5.1.1 / OpenTouryo#798 / #573");

                r.Target(client.Target.DisplayName + " GET /Account/AssertionConsumerService");

                (string step, string what, Func<string, string> edit, string reason)[] cases = new (string, string, Func<string, string>, string)[]
                {
                    ("(1)", "SubjectConfirmationData を持つ SubjectConfirmation の Method を holder-of-key にする",
                        xml => Saml2XmlSigner.WithSubjectConfirmationMethod(xml, "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"),
                        "SubjectConfirmation が bearer でない"),
                    ("(2)", "Assertion の Conditions に、評価できない条件（saml:Condition）を足す",
                        xml => Saml2XmlSigner.WithUnknownCondition(xml),
                        "評価できない条件が付いている"),
                };

                foreach ((string step, string what, Func<string, string> edit, string reason) in cases)
                {
                    r.Step(step + " " + what + "。IdP の鍵で署名し直して渡す");

                    SelfTestResponse res = await SelfTestPostResponseAsync(client);
                    string html = await GetHtmlAsync(client,
                        res.AcsUrl, Saml2.ToSignedRedirectResponseQuery(edit(res.Xml), rsa, res.RelayState));

                    r.Verify(step + " 受けない（ABNORMAL_END）", !IsNormal(html) && html.Contains("ABNORMAL_END"),
                        "ABNORMAL_END", Judge(html));

                    bool shown = html.Contains(reason)
                        && !html.Contains("署名または XML（スキーマ）の検証で落ちた");

                    r.Verify(step + " **理由に「" + reason + "」を出す**（「署名が不正」ではない）", shown,
                        reason,
                        html.Contains("署名または XML（スキーマ）の検証で落ちた") ? "**「署名が不正」の理由**" : "理由が違う");
                }

                r.Done();
            }
        }

        /// <summary>応答の XML の Conditions の NotBefore を書き換える（#453）</summary>
        /// <param name="xml">応答の XML</param>
        /// <param name="notBefore">NotBefore（UTC）</param>
        /// <returns>書き換えた XML（**XML の中の署名は合わなくなる**。Redirect で署名し直して使う）</returns>
        /// <remarks>
        /// **SubjectConfirmationData には入れない**（SAML Profiles §4.1.4.2 は、Web SSO の bearer の SubjectConfirmationData に
        /// NotBefore を入れることを禁じる。**仕様にあり得る形で測る**。#453 の別モデルのレビュー）。
        /// </remarks>
        private static string WithNotBefore(string xml, DateTime notBefore)
        {
            System.Xml.XmlDocument doc = new System.Xml.XmlDocument() { PreserveWhitespace = true, XmlResolver = null };
            doc.LoadXml(xml);

            int count = 0;

            foreach (System.Xml.XmlElement e in doc.SelectNodes("//*[local-name()='Conditions']"))
            {
                e.SetAttribute("NotBefore", notBefore.ToString("yyyy-MM-ddTHH:mm:ssZ"));
                count++;
            }

            Assert.True(count > 0, "前提: 応答に Conditions が在ること");

            return doc.OuterXml;
        }

        /// <summary>自己テストの「POST &amp; POST」で、IdP の POST の応答を得る（ACS へは渡さない）</summary>
        private static async Task<SelfTestResponse> SelfTestPostResponseAsync(IdPClient client)
        {
            HttpResponseMessage started = await client.StartSelfTestAsync("Saml2PostPostBinding", "normal");
            string form = await started.Content.ReadAsStringAsync();
            Dictionary<string, string> hidden = Html.HiddenInputs(form);

            Assert.True(hidden != null && hidden.ContainsKey("SAMLRequest"), "前提: 要求の自動送信フォームが返ること");

            HttpResponseMessage idp = await client.PostFormAsync(
                client.ToLocalUrl(Html.FormAttribute(form, "action")), hidden);

            string responseForm = await idp.Content.ReadAsStringAsync();
            Dictionary<string, string> responseHidden = Html.HiddenInputs(responseForm);

            Assert.True(responseHidden != null && responseHidden.ContainsKey("SAMLResponse"), "前提: IdP が POST の応答を返すこと");

            return new SelfTestResponse()
            {
                AcsUrl = client.ToLocalUrl(Html.FormAttribute(responseForm, "action")),
                Xml = Saml2.FromPostValue(responseHidden["SAMLResponse"]),
                RelayState = responseHidden.ContainsKey("RelayState") ? responseHidden["RelayState"] : ""
            };
        }

        /// <summary>自己テストの POST の応答</summary>
        private sealed class SelfTestResponse
        {
            /// <summary>ACS の URL</summary>
            public string AcsUrl { get; set; }

            /// <summary>応答の XML</summary>
            public string Xml { get; set; }

            /// <summary>RelayState</summary>
            public string RelayState { get; set; }
        }

        #endregion

        #region RT-450.2 ID 連携の ACS

        /// <summary>RT-450.2 ID 連携の ACS が、上流の Redirect の応答を確かめる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT450_2_ID連携のACSがRedirectの応答を確かめる(string targetKey)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                string upstream = await Saml2Federation.SkipIfNotAvailableAsync(probe);

                TestReport r = this.Report("RT-450.2",
                    "ID 連携の ACS が、上流の Redirect Binding の応答（GET）を確かめる",
                    "**ID 連携の ACS も、Redirect の応答（GET）を受ける**（Redirect で返す外部の上流のため）。"
                    + "**上流の POST の応答から、上流の鍵で署名した Redirect の応答を作り直して渡す。**"
                    + "正しく署名したものでサインインし、署名の後の書き換えと、別の開始の応答（`InResponseTo` が違う）ではサインインしない",
                    "SAML Bindings §3.4.4.1・SAML Profiles §4.1.4.3 / #450");

                r.Target(probe.Target.DisplayName + " GET " + Saml2Federation.AcsActionPath + " ← 上流 " + upstream);

                r.Step("(1) 正しく署名した Redirect の応答で、サインインする");

                bool ok = await this.FederateByRedirectAsync(targetKey, upstream, (fed, rsa, older) =>
                    Saml2.ToSignedRedirectResponseQuery(Xml(fed), rsa, RelayState(fed)));

                r.Verify("サインインする", ok, "サインインする", ok ? "サインインした" : "**サインインしない**");

                Assert.True(ok, "前提: 正しく署名した Redirect の応答でサインインできること");

                r.Step("(2) 署名の後に RelayState を書き換える");

                bool relay = await this.FederateByRedirectAsync(targetKey, upstream, (fed, rsa, older) =>
                    Saml2.ReplaceQueryValue(Saml2.ToSignedRedirectResponseQuery(Xml(fed), rsa, RelayState(fed)),
                        "RelayState", RelayState(fed) + "x"));

                r.Verify("サインインしない", !relay, "サインインしない", relay ? "**サインインした**" : "サインインしない");

                r.Step("(3) Signature を壊す");

                bool broken = await this.FederateByRedirectAsync(targetKey, upstream, (fed, rsa, older) =>
                {
                    string signed = Saml2.ToSignedRedirectResponseQuery(Xml(fed), rsa, RelayState(fed));

                    return Saml2.ReplaceQueryValue(signed, "Signature",
                        Flip(Saml2.QueryValue(signed, "Signature")));
                });

                r.Verify("サインインしない", !broken, "サインインしない", broken ? "**サインインした**" : "サインインしない");

                r.Step("(4) 別の開始の応答を、正しく署名して渡す（InResponseTo が違う）");

                bool mixed = await this.FederateByRedirectAsync(targetKey, upstream, (fed, rsa, older) =>
                    Saml2.ToSignedRedirectResponseQuery(Xml(older), rsa, RelayState(fed)), needOlder: true);

                r.Verify("サインインしない", !mixed, "サインインしない", mixed ? "**サインインした**" : "サインインしない");

                r.Done();
            }
        }

        /// <summary>新しいブラウザで ID 連携を始め、上流の応答を Redirect の応答に作り直して ACS へ GET で渡し、サインインしたかを返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstream">上流のオリジン</param>
        /// <param name="makeQuery">クエリを作る（今回の開始の応答・上流の鍵・前の開始の応答）</param>
        /// <param name="needOlder">前の開始の応答を先に得るか</param>
        /// <returns>サインインしたか</returns>
        private async Task<bool> FederateByRedirectAsync(
            string targetKey, string upstream,
            Func<Saml2FederationResult, RSA, Saml2FederationResult, string> makeQuery, bool needOlder = false)
        {
            using (IdPClient client = this.Client(targetKey))
            using (X509Certificate2 cert = Saml2.LoadIdPCertificate(client, "SHA256RSA_Upstream.pfx"))
            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                Assert.True(await IdFederation.SignInUpstreamAsync(client, upstream), "前提: 上流にサインインできること");

                Saml2FederationResult older = needOlder ? await UpstreamResponseAsync(client) : null;
                Saml2FederationResult fed = await UpstreamResponseAsync(client);

                string acs = fed.AcsUrl + (fed.AcsUrl.Contains("?") ? "&" : "?") + makeQuery(fed, rsa, older);

                await client.GetAsync(client.ToLocalUrl(acs));

                return await IdFederation.IsSignedInAsync(client);
            }
        }

        /// <summary>ID 連携を始め、上流の POST の応答を得る（ACS へは渡さない）</summary>
        private static async Task<Saml2FederationResult> UpstreamResponseAsync(IdPClient client)
        {
            Saml2FederationResult fed = await Saml2Federation.StartAsync(client);

            Assert.False(string.IsNullOrEmpty(fed.SsoUrl), "前提: 上流へ送られること");

            fed = await Saml2Federation.FollowSsoAsync(client, fed.SsoUrl, fed, false);

            Assert.True(fed.AcsForm != null && fed.AcsForm.ContainsKey("SAMLResponse"), "前提: 上流が POST の応答を返すこと");

            return fed;
        }

        /// <summary>上流の応答の XML</summary>
        private static string Xml(Saml2FederationResult fed)
        {
            return Saml2.FromPostValue(fed.AcsForm["SAMLResponse"]);
        }

        /// <summary>上流の応答の RelayState</summary>
        private static string RelayState(Saml2FederationResult fed)
        {
            return fed.AcsForm.ContainsKey("RelayState") ? fed.AcsForm["RelayState"] : "";
        }

        #endregion

        #region 共通

        /// <summary>ACS へ GET で渡し、画面を返す</summary>
        private static async Task<string> GetHtmlAsync(IdPClient client, string acsUrl, string query)
        {
            HttpResponseMessage res = await client.GetAsync(acsUrl + (acsUrl.Contains("?") ? "&" : "?") + query);

            //  **net10.0 版の Razor は非 ASCII を数値文字参照で出す**ので、戻してから判定する（WebSsoBindingTests と同じ）。
            return System.Net.WebUtility.HtmlDecode(await res.Content.ReadAsStringAsync());
        }

        /// <summary>自己テストの判定が NORMAL_END か</summary>
        private static bool IsNormal(string html)
        {
            return html.Contains("NORMAL_END") && !html.Contains("ABNORMAL_END");
        }

        /// <summary>自己テストの判定（記録用）</summary>
        private static string Judge(string html)
        {
            return html.Contains("ABNORMAL_END") ? "ABNORMAL_END"
                : (html.Contains("NORMAL_END") ? "**NORMAL_END**" : "判定が無い（エラー画面など）");
        }

        /// <summary>base64 の値の 1 文字目を替える（署名を壊す）</summary>
        private static string Flip(string base64)
        {
            return (base64[0] == 'A' ? "B" : "A") + base64.Substring(1);
        }

        #endregion
    }
}
