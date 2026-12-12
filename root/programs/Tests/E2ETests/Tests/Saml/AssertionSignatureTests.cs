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
//* クラス名        ：AssertionSignatureTests
//* クラス日本語名  ：RT-529.1 ID 連携の ACS が、Assertion だけを署名した応答・Response の Issuer が無い応答を受ける
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/12  玄人 幸道         新規（Open棟梁 の部品の更新 OpenTouryo#789 で、受ける応答の範囲が広がった分を測る。#529）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Saml</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Saml
{
    /// <summary>
    /// RT-529.1 ID 連携の ACS（SP の役）が、Assertion だけを署名した応答・Response の Issuer が無い応答を受ける。
    /// </summary>
    /// <remarks>
    /// **Open棟梁 の部品の更新（OpenTouryo#789）で、SP の役の検証（`SAML2Client.VerifyResponseWithReason`）が受ける応答の範囲が広がった。**
    /// - **Assertion だけを署名した応答**（Response を署名しない。SAML Profiles §4.1.4.5 の形。OpenTouryo#769）を通す。
    ///   Issuer・InResponseTo は、署名した Assertion から採る
    /// - **Response の Issuer が無い応答**（SAML Core 3.2.2 で任意。OpenTouryo#777）を通す。Assertion の Issuer で照合する
    ///
    /// **上流の MPAS は Response だけを署名し、Response の Issuer も入れる**ので、通しは広がった分を踏まない。
    /// **上流の本物の POST の応答を、上流の鍵（`SHA256RSA_Upstream.pfx`）で署名し直して ACS へ POST する**（`Saml2XmlSigner`）。
    ///
    /// | 渡すもの | 期待 |
    /// |---|---|
    /// | 対照：Response だけを、テストの署名で署名し直したもの | サインインする（テストの署名を、部品が検証できる） |
    /// | Assertion だけを署名したもの | サインインする（OpenTouryo#769） |
    /// | Assertion だけを署名し、Response の Issuer を外したもの | サインインする（OpenTouryo#769・#777） |
    /// | Response の Issuer を外し、Response を署名し直したもの | サインインする（OpenTouryo#777） |
    /// | Assertion だけを署名した後に、Assertion の NameID を書き換えたもの | しない（署名が合わない） |
    /// | Assertion だけを署名し、Response の InResponseTo（署名の外）を別の値にしたもの | しない（Response と Assertion の食い違い） |
    /// | Assertion だけを署名し、その前に署名の無い別の Assertion を挿したもの | しない（XML Signature Wrapping） |
    /// | 署名をすべて外したもの | しない |
    /// </remarks>
    public class AssertionSignatureTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AssertionSignatureTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-529.1 ID 連携の ACS が、Assertion だけを署名した応答・Response の Issuer が無い応答を受ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT529_1_ID連携のACSがAssertionだけを署名した応答とIssuerの無い応答を受ける(string targetKey)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                string upstream = await Saml2Federation.SkipIfNotAvailableAsync(probe);

                TestReport r = this.Report("RT-529.1",
                    "ID 連携の ACS が、Assertion だけを署名した応答と、Response の Issuer が無い応答を受ける。署名の外の値の食い違い・署名の無い Assertion の挿し込みでは、サインインしない",
                    "**SAML Profiles §4.1.4.5 は、Response の署名が無いとき、Assertion の署名を確かめれば足りるとし、"
                    + "SAML Core 3.2.2 は Response の Issuer を任意とする。**"
                    + "**以前は、Open棟梁 の部品がどちらも断っていた**（OpenTouryo#769・#777。OpenTouryo#789 で通すようになった）。"
                    + "**上流の本物の POST の応答を、上流の鍵で署名し直して渡す。**"
                    + "**Assertion だけを署名した応答では、Response の側の値は署名されていない**ので、署名した Assertion と食い違えば断り、"
                    + "署名の無い Assertion を足しても、その値でサインインしない",
                    "SAML Profiles §4.1.4.5・SAML Core 3.2.2・SAML Core 5.4.2 / #529");

                r.Target(probe.Target.DisplayName + " POST " + Saml2Federation.AcsActionPath + " ← 上流 " + upstream);

                r.Step("(1) 対照：Response だけを、テストの署名で署名し直す");

                bool control = await this.FederateByPostAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.SignResponseOnly(xml, cert));

                r.Verify("サインインする（テストの署名を検証できる）", control,
                    "サインインする", control ? "サインインした" : "**サインインしない**");

                Assert.True(control, "前提: テストの署名で署名し直した応答でサインインできること");

                r.Step("(2) Assertion だけを署名する（Response の署名を外す）");

                bool assertionOnly = await this.FederateByPostAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.SignAssertionOnly(xml, cert));

                r.Verify("サインインする（OpenTouryo#769）", assertionOnly,
                    "サインインする", assertionOnly ? "サインインした" : "**サインインしない**");

                r.Step("(3) Assertion だけを署名し、Response の Issuer を外す");

                bool assertionOnlyNoIssuer = await this.FederateByPostAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.SignAssertionOnly(Saml2XmlSigner.RemoveResponseIssuer(xml), cert));

                r.Verify("サインインする（OpenTouryo#769・#777）", assertionOnlyNoIssuer,
                    "サインインする", assertionOnlyNoIssuer ? "サインインした" : "**サインインしない**");

                r.Step("(4) Response の Issuer を外し、Response を署名し直す");

                bool responseNoIssuer = await this.FederateByPostAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.SignResponseOnly(Saml2XmlSigner.RemoveResponseIssuer(xml), cert));

                r.Verify("サインインする（OpenTouryo#777）", responseNoIssuer,
                    "サインインする", responseNoIssuer ? "サインインした" : "**サインインしない**");

                r.Step("(5) Assertion だけを署名した後に、Assertion の NameID を書き換える");

                bool tampered = await this.FederateByPostAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.WithNameId(Saml2XmlSigner.SignAssertionOnly(xml, cert), "e2e-tampered"));

                r.Verify("サインインしない（署名が合わない）", !tampered,
                    "サインインしない", tampered ? "**サインインした**" : "サインインしない");

                r.Step("(6) Assertion だけを署名し、Response の InResponseTo（署名の外）を別の値にする");

                bool conflicted = await this.FederateByPostAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.WithResponseInResponseTo(
                        Saml2XmlSigner.SignAssertionOnly(xml, cert), Saml2.NewId()));

                r.Verify("サインインしない（Response と Assertion の食い違い）", !conflicted,
                    "サインインしない", conflicted ? "**サインインした**" : "サインインしない");

                r.Step("(7) Assertion だけを署名し、その前に署名の無い別の Assertion を挿す（XML Signature Wrapping）");

                bool wrapped = await this.FederateByPostAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.WithWrappedAssertion(
                        Saml2XmlSigner.SignAssertionOnly(xml, cert), "e2e-wrapped"));

                r.Verify("サインインしない（署名の無い Assertion を使わない）", !wrapped,
                    "サインインしない", wrapped ? "**サインインした**" : "サインインしない");

                r.Step("(8) 署名をすべて外す");

                bool unsigned = await this.FederateByPostAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2.RemoveXmlSignatures(xml));

                r.Verify("サインインしない", !unsigned,
                    "サインインしない", unsigned ? "**サインインした**" : "サインインしない");

                r.Done();
            }
        }

        /// <summary>新しいブラウザで ID 連携を始め、上流の POST の応答を書き換えて ACS へ POST し、サインインしたかを返す</summary>
        /// <param name="r">TestReport（500 になっていないかを確かめる）</param>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstream">上流のオリジン</param>
        /// <param name="transform">応答の XML を書き換える（XML・上流の証明書）</param>
        /// <returns>サインインしたか</returns>
        private async Task<bool> FederateByPostAsync(
            TestReport r, string targetKey, string upstream, Func<string, X509Certificate2, string> transform)
        {
            using (IdPClient client = this.Client(targetKey))
            using (X509Certificate2 cert = Saml2.LoadIdPCertificate(client, "SHA256RSA_Upstream.pfx"))
            {
                Assert.True(await IdFederation.SignInUpstreamAsync(client, upstream), "前提: 上流にサインインできること");

                Saml2FederationResult fed = await Saml2Federation.StartAsync(client);

                Assert.False(string.IsNullOrEmpty(fed.SsoUrl), "前提: 上流へ送られること");

                fed = await Saml2Federation.FollowSsoAsync(client, fed.SsoUrl, fed, false);

                Assert.True(fed.AcsForm != null && fed.AcsForm.ContainsKey("SAMLResponse"), "前提: 上流が POST の応答を返すこと");

                string xml = transform(Saml2.FromPostValue(fed.AcsForm["SAMLResponse"]), cert);

                Dictionary<string, string> form = new Dictionary<string, string>(fed.AcsForm);
                form["SAMLResponse"] = Saml2.ToPostValue(xml);

                HttpResponseMessage acs = await client.PostFormAsync(fed.AcsUrl, form);
                int status = (int)acs.StatusCode;

                r.Verify("ACS が 500 にしない", status != 500, "500 でない", (status == 500) ? "**500**" : "HTTP " + status);

                return await Saml2Federation.IsSignedInAsync(client);
            }
        }
    }
}
