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
//* クラス名        ：IdFederationStateTests
//* クラス日本語名  ：RT-449 ID 連携の戻りは、そのブラウザで始めた連携のものだけを受ける
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/30  玄人 幸道         新規（#449）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-449 ID 連携（MPAS が RP・SP の役）の戻りは、**そのブラウザで始めた連携のものだけ**を受ける。
    /// </summary>
    /// <remarks>
    /// **途中の状態（`state`・`nonce`・PKCE・要求の ID）は、開始したブラウザの Cookie に在る**（#449。以前はセッション）。
    /// **以前は、状態が無い戻りでも、照合の値が無いまま進んだ。**
    ///
    /// | | 以前 | いま |
    /// |---|---|---|
    /// | OIDC | **要求の `state` も無ければ、照合が通った**（`nonce`・PKCE も無い要求の `code` なら、サインインまで進んだ） | 状態が無ければ断る |
    /// | SAML2 | **`RelayState`・`InResponseTo` の照合が効かず、別のブラウザで受けた応答でもサインインした** | 状態が無ければ断る |
    ///
    /// **連携を始めていないブラウザ**（別の `IdPClient`）に、上流の正しい応答を渡して確かめる。
    /// </remarks>
    public class IdFederationStateTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationStateTests(ITestOutputHelper output) : base(output) { }

        #region RT-449.2

        /// <summary>RT-449.2 OIDC：連携を始めていないブラウザに、state の無い認可応答を渡しても、サインインしない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT449_2_OIDCの連携を始めていないブラウザは認可応答を受けない(string targetKey)
        {
            using (IdPClient starter = this.Client(targetKey))
            using (IdPClient victim = this.Client(targetKey))
            {
                string upstream = await IdFederation.SkipIfUpstreamIsDownAsync(starter);

                TestReport r = this.Report("RT-449.2",
                    "OIDC の ID 連携：連携を始めていないブラウザに、上流の認可応答（state なし）を渡しても、サインインしない",
                    "**戻りは、そのブラウザで始めた連携のものだけを受ける**（開始で控えた `state` が無ければ断る）。"
                    + "**以前は、要求の `state` も無ければ照合が通り**、`nonce`・PKCE の無い要求で得た `code` なら、"
                    + "**渡されたブラウザが上流の利用者としてサインインした**（ログイン CSRF）",
                    "RFC 6749 §10.12 / #449");

                r.Target(starter.Target.DisplayName + " ← 上流 " + upstream);

                r.Step("(1) 別のブラウザで、上流にサインインし、連携の認可要求の形を得る");

                bool upstreamSignedIn = await IdFederation.SignInUpstreamAsync(starter, upstream);

                Assert.True(upstreamSignedIn, "前提: 上流にサインインできること");

                FederationResult fed = await IdFederation.FederateAsync(starter, TestEnv.TestUserName(targetKey));

                Assert.False(string.IsNullOrEmpty(fed.AuthorizeUrl), "前提: 上流の認可要求の形を得られること");

                r.Step("(2) state・nonce・PKCE を外した認可要求で、上流から code を得る（form_post）");

                string bare = WithoutParameters(fed.AuthorizeUrl,
                    "state", "nonce", "code_challenge", "code_challenge_method");

                HttpResponseMessage res = await starter.GetAsync(bare);
                string html = await res.Content.ReadAsStringAsync();
                Dictionary<string, string> hidden = Html.HiddenInputs(html);
                string action = Html.FormAttribute(html, "action");

                bool gotCode = hidden != null && hidden.ContainsKey("code") && !string.IsNullOrEmpty(action);

                r.Verify("前提：上流が code を返す（form_post）", gotCode,
                    "返す", gotCode ? "返した" : "**返さない**（測れない）");

                Assert.True(gotCode, "前提: state・nonce・PKCE の無い要求に、上流が code を返すこと");

                r.Observe("form_post に state が在るか", hidden.ContainsKey("state") ? "在る" : "無い");

                r.Step("(3) 連携を始めていないブラウザで、その form_post を送る");

                HttpResponseMessage callback = await victim.PostFormAsync(action, hidden);

                r.Observe("戻りの応答", ((int)callback.StatusCode).ToString()
                    + (callback.Headers.Location != null ? " → " + callback.Headers.Location : ""));

                bool signedIn = await IdFederation.IsSignedInAsync(victim);

                r.Verify("連携を始めていないブラウザは、サインインしない", !signedIn,
                    "サインインしない", signedIn ? "**サインインした**" : "サインインしない");

                r.Done();
            }
        }

        #endregion

        #region RT-449.3

        /// <summary>RT-449.3 SAML2：連携を始めていないブラウザに、上流の応答を渡しても、サインインしない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT449_3_SAML2の連携を始めていないブラウザは応答を受けない(string targetKey)
        {
            using (IdPClient starter = this.Client(targetKey))
            using (IdPClient victim = this.Client(targetKey))
            {
                string upstream = await Saml2Federation.SkipIfNotAvailableAsync(starter);

                TestReport r = this.Report("RT-449.3",
                    "SAML2 の ID 連携：連携を始めていないブラウザに、上流の応答を渡しても、サインインしない",
                    "**応答は、そのブラウザで始めた連携のものだけを受ける**（開始で控えた `RelayState` と要求の ID が無ければ断る）。"
                    + "**以前は、控えた値が無いと `RelayState`・`InResponseTo` の照合が効かず**、"
                    + "**渡されたブラウザが上流の利用者としてサインインした**（ログイン CSRF）。"
                    + "対照として、始めたブラウザでは同じ応答を受ける",
                    "SAML Profiles §4.1.4.3 / #449");

                r.Target(starter.Target.DisplayName + " ← 上流 " + upstream);

                r.Step("(1) 別のブラウザで、上流にサインインし、連携を始めて、上流の応答を得る");

                bool upstreamSignedIn = await IdFederation.SignInUpstreamAsync(starter, upstream);

                Assert.True(upstreamSignedIn, "前提: 上流にサインインできること");

                Saml2FederationResult fed = await Saml2Federation.StartAsync(starter);

                Assert.False(string.IsNullOrEmpty(fed.SsoUrl), "前提: 上流へ送られること");

                fed = await Saml2Federation.FollowSsoAsync(starter, fed.SsoUrl, fed);

                bool gotResponse = fed.AcsForm != null && fed.AcsForm.ContainsKey("SAMLResponse");

                r.Verify("前提：上流が応答を返す（POST の自動送信フォーム）", gotResponse,
                    "返す", gotResponse ? "返した" : "**返さない**（測れない）");

                Assert.True(gotResponse, "前提: 上流が応答を返すこと");

                r.Step("(2) 連携を始めていないブラウザで、その応答を ACS へ送る");

                HttpResponseMessage acs = await victim.PostFormAsync(fed.AcsUrl, fed.AcsForm);

                r.Observe("ACS の応答", ((int)acs.StatusCode).ToString()
                    + (acs.Headers.Location != null ? " → " + acs.Headers.Location : ""));

                bool victimSignedIn = await IdFederation.IsSignedInAsync(victim);

                r.Verify("連携を始めていないブラウザは、サインインしない", !victimSignedIn,
                    "サインインしない", victimSignedIn ? "**サインインした**" : "サインインしない");

                r.Step("(3) 対照：始めたブラウザで、同じ応答を ACS へ送る");

                await starter.PostFormAsync(fed.AcsUrl, fed.AcsForm);

                bool starterSignedIn = await IdFederation.IsSignedInAsync(starter);

                r.Verify("始めたブラウザは、サインインする", starterSignedIn,
                    "サインインする", starterSignedIn ? "サインインした" : "**サインインしない**");

                r.Done();
            }
        }

        #endregion

        /// <summary>URL のクエリから、指定のパラメタを外す</summary>
        /// <param name="url">URL</param>
        /// <param name="names">外す名前</param>
        /// <returns>URL</returns>
        private static string WithoutParameters(string url, params string[] names)
        {
            int q = url.IndexOf('?');

            if (q < 0)
            {
                return url;
            }

            IEnumerable<string> kept = url.Substring(q + 1).Split('&')
                .Where(kv => !names.Contains(kv.Split('=')[0]));

            return url.Substring(0, q) + "?" + string.Join("&", kept);
        }
    }
}
