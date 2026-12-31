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
//* クラス名        ：Saml2AcsUrlSchemeTests
//* クラス日本語名  ：RT-625 SAML2 の IdP の役は、http・https でない ACS URL へ応答を返さない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/29  玄人 幸道         新規（#625）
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
    /// RT-625. **SAML2 の IdP の役は、http・https の絶対 URI でない ACS URL（`redirect_uri_saml`）へ応答を返さず、管理画面でも登録させない。**
    /// </summary>
    /// <remarks>
    /// **IdP の役は、応答を ACS URL を `<form action>` に出した画面で、自動で送って返す**（`PostBinding.cshtml`）。
    /// **以前は ACS URL のスキームを見ておらず**、`javascript:` などの ACS URL の SP にサインインした利用者の画面で、
    /// **送ったところで IdP のオリジンのスクリプトとして動きえた**（OIDC の form_post は #433 で塞いでいた。
    /// Keycloak の GHSA-8rmm-gm28-pj8q・GHSA-3p62-6fjh-3p5h の型を当てて見つけた。#597）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-625.1`** | **管理画面は、`javascript:` の ACS URL を入力のエラーにし、登録しない** |
    /// | **`RT-625.2`** | **ACS URL が `javascript:` の SP（種データの `TestClient_56`）の要求に、自動送信のフォームを返さない** |
    ///
    /// - `RT-625.1` は共有のテスト利用者で登録を試みるので、一覧を数える `RT-277.9` と同時に動かさない（`SharedUserClientList`）
    /// - 通す値と断る値の境目は、単体テストの `AcsUrlListTests` が測る
    /// </remarks>
    [Collection(SharedUserClientList.Name)]
    public class Saml2AcsUrlSchemeTests : TargetTestBase
    {
        /// <summary>登録させない ACS URL</summary>
        private const string PseudoSchemeAcsUrl = "javascript:alert(625)";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public Saml2AcsUrlSchemeTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-625.1

        /// <summary>RT-625.1 管理画面は、javascript: の ACS URL を登録しない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62501_管理画面はjavascriptのACSURLを登録しない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                string opened = await client.GetStringAsync("/Manage/AddSaml2OAuth2Data");

                Skip.IfNot(Html.HasField(opened, "ClientSecret"),
                    "クライアント登録の画面が開きません"
                    + "（CanEditSaml2OAuth2Data / EnableEditingOfUserAttribute を確認）。");

                TestReport r = this.Report("RT-625.1",
                    "**管理画面（/Manage/AddSaml2OAuth2Data）は、ACS URL（RedirectUriSaml）が http・https の絶対 URI でなければ、入力のエラーにして登録しない**",
                    "**IdP の役は、ACS URL を自動送信のフォームの action に出す**ので、**擬似スキームの ACS URL を登録させない**（#625）。"
                    + "**以前は長さしか見ておらず、`javascript:` の ACS URL も登録できた。**",
                    "#625 / AcsUrlListAttribute");

                r.Target("POST /Manage/AddSaml2OAuth2Data（RedirectUriSaml = " + Saml2AcsUrlSchemeTests.PseudoSchemeAcsUrl + "）");

                r.Step("(1) client_id・client_secret を作ってから、ACS URL を擬似スキームにして「追加」を押す");

                Dictionary<string, string> form = ManageClientRegistration.Harvest(opened);
                form = ManageClientRegistration.Harvest(
                    await ManageClientRegistration.PostAsync(client, form, "submit.ClientID"));

                string clientId = ManageClientRegistration.Value(form, "ClientID") ?? "";
                Assert.False(string.IsNullOrEmpty(clientId), "前提: client_id を作れること");

                form = ManageClientRegistration.Harvest(
                    await ManageClientRegistration.PostAsync(client, form, "submit.ClientSecret"));

                form["RedirectUriSaml"] = Saml2AcsUrlSchemeTests.PseudoSchemeAcsUrl;

                string html = await ManageClientRegistration.PostAsync(client, form, "submit.Add");

                List<string> listed = await ManageClientRegistration.ListAsync(client);

                try
                {
                    r.Step("(2) 登録されていないこと、入力のエラーが出ること");

                    r.Verify("登録されない（一覧に出ない）", !listed.Contains(clientId),
                        "出ない", listed.Contains(clientId) ? "**出た**" : "出ない");

                    //  **文言は英語・日本語のどちらでも、記号 test_self_saml を含む**（AcsUrlSchemeErrMsg）
                    r.Verify("入力のエラーが出る", html.Contains("test_self_saml"),
                        "出る", html.Contains("test_self_saml") ? "出た" : "**出ない**");
                }
                finally
                {
                    if (listed.Contains(clientId))
                    {
                        await ManageClientRegistration.RemoveOneAsync(client, clientId);
                    }
                }

                r.Done();
            }
        }

        #endregion

        #region RT-625.2

        /// <summary>RT-625.2 ACS URL が javascript: の SP の要求に、自動送信のフォームを返さない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62502_ACSURLがjavascriptのSPに応答を返さない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-625.2",
                    "**ACS URL が http・https の絶対 URI でない SP（登録の画面を通らない登録）の要求に、IdP は自動送信のフォーム（SAMLResponse）を返さない**",
                    "**応答は、ACS URL を `<form action>` に出し、自動で送る画面で返す**（`PostBinding.cshtml`）。"
                    + "**擬似スキームの action は、送ったところで IdP のオリジンのスクリプトとして動く**ので、**返す先が決まらないものとしてエラー画面にする**（#625。OIDC の form_post は #433）。"
                    + "**設定ファイルのクライアントと前からある登録は画面を通らない**ので、応答の側でも塞ぐ。",
                    "#625 / 設計：CmnEndpoints.CreateSamlResponse のコメント");

                string clientId = KnownClients.SeededClientId(KnownClients.TestClient_56);

                Assert.False(string.IsNullOrEmpty(clientId),
                    "前提: " + KnownClients.TestClient_56 + " の client_id が分かること（種データ）");

                r.Target("GET /saml2request（client_name=" + KnownClients.TestClient_56 + "。ACS URL = " + Saml2AcsUrlSchemeTests.PseudoSchemeAcsUrl + "）");

                string xml = Saml2.BuildAuthnRequest(
                    Saml2.NewId(), "http://" + clientId,
                    Saml2.FormatUnspecified, Saml2.BindingPost);

                HttpResponseMessage res = await client.GetAsync("/saml2request?" + Saml2.SignedRequestQuery(client, xml));
                string body = await res.Content.ReadAsStringAsync();

                Dictionary<string, string> hidden = Html.HiddenInputs(body);
                string action = Html.FormAttribute(body, "action") ?? "";

                r.Observe("応答", "HTTP " + (int)res.StatusCode);

                r.Verify("自動送信のフォームに SAMLResponse を入れない", !hidden.ContainsKey("SAMLResponse"),
                    "入れない", hidden.ContainsKey("SAMLResponse") ? "**入れた**" : "入れない");

                r.Verify("フォームの action に擬似スキームを出さない",
                    !action.Trim().ToLowerInvariant().StartsWith("javascript:"),
                    "出さない", action.Trim().ToLowerInvariant().StartsWith("javascript:") ? "**" + action + "**" : "出さない");

                r.Done();
            }
        }

        #endregion
    }
}
