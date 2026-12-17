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
//* クラス名        ：PublicClientConsentTests
//* クラス日本語名  ：RT-555 秘密を持たないクライアントは、記録した同意で同意の画面を飛ばさない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#555）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-555 **秘密を持たないクライアントは、記録した同意で同意の画面を飛ばさない**（#555）。
    /// </summary>
    /// <remarks>
    /// **以前は、秘密を持たないクライアント（PKCE だけで引き換える公開クライアント）でも、前に記録した同意があれば、
    /// 同意の画面を出さずに認可コードを返し、`prompt=none` にも認可コードを返していた。**
    /// 身元を確かめられないので、ほかのアプリが `redirect_uri` を横取りして始めた認可にも、利用者の関与なしに応じた
    /// （ASVS 5.0.0 10.7.1・RFC 6749 §10.2。PKCE は攻撃者が作るので防げない）。
    /// **登録に `auth` を明記したクライアントは、管理者の判断で、今までどおり飛ばす**（ここでは測らない）。
    /// </remarks>
    public class PublicClientConsentTests : TargetTestBase
    {
        /// <summary>RFC 7636 附録 B の code_challenge</summary>
        private const string PkceChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PublicClientConsentTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-555.1 秘密を持たないクライアントは、同意した後も、毎回同意の画面を出し、prompt=none は consent_required</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT55501_秘密を持たないクライアントは記録した同意で飛ばさない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);
                ClientRegistration conf = Flows.Registration(client, KnownClients.TestClient);

                TestReport r = this.Report("RT-555.1",
                    "秘密を持たないクライアント（" + KnownClients.AuthenticationDeviceWeb + "）は、同意した後の認可要求でも、同意の画面を出し、"
                    + "`prompt=none` には `consent_required` を返す。秘密を持つクライアントは、今までどおり記録した同意で飛ばす",
                    "**認可サーバは、身元を確かめられないクライアントに、毎回、利用者の同意をはっきり求める**（ASVS 5.0.0 10.7.1）。"
                    + "**認証しないクライアントの繰り返しの認可要求を、利用者の能動的な関与なしに処理しない**（RFC 6749 §10.2 の SHOULD NOT）。"
                    + "**以前は、記録した同意で同意の画面を飛ばし、`prompt=none` にも認可コードを返していた**（#555）。",
                    "ASVS 5.0.0 10.7.1 / RFC 6749 §10.2 / OIDC Core 1.0 §3.1.2.6 / #555");

                r.Target(client.Target.DisplayName + " / client_name=" + KnownClients.AuthenticationDeviceWeb
                    + "（秘密を持たない）・" + KnownClients.TestClient + "（秘密を持つ）");

                r.Step("(1) 秘密を持たないクライアントで、同意の画面から同意する（同意を記録する）");

                AuthZResponse first = await client.AuthorizeAsync(PublicClientConsentTests.Parameters(pub, "state-rt5551a", null));

                if (first.NeedsConsent)
                {
                    first = await client.GrantConsentAsync(first);
                }

                r.Verify("同意すると、認可コードが返る", !string.IsNullOrEmpty(first.Code),
                    "code あり", string.IsNullOrEmpty(first.Code) ? "**無し**（" + first.ToString() + "）" : "あり（値は伏せる）");

                Assert.False(string.IsNullOrEmpty(first.Code), "前提: 同意して認可コードが返ること（" + first.ToString() + "）");

                r.Step("(2) 同じクライアント・同じ scope で、もう一度認可要求を送る");

                AuthZResponse second = await client.AuthorizeAsync(PublicClientConsentTests.Parameters(pub, "state-rt5551b", null));

                r.Verify("**同意の画面を出す**（記録した同意で飛ばさない）", second.NeedsConsent,
                    "同意の画面", second.NeedsConsent ? "出た" : "**出なかった**（" + second.ToString() + "）");

                r.Verify("認可コードを返さない", string.IsNullOrEmpty(second.Code),
                    "code 無し", string.IsNullOrEmpty(second.Code) ? "無し" : "**返った**");

                r.Step("(3) 同じクライアントで、prompt=none の認可要求を送る");

                AuthZResponse none = await client.AuthorizeAsync(PublicClientConsentTests.Parameters(pub, "state-rt5551c", "none"));

                r.VerifyEqual("prompt=none は consent_required", "consent_required", none.Error ?? "（無し。" + none.ToString() + "）");

                r.Verify("認可コードを返さない", string.IsNullOrEmpty(none.Code),
                    "code 無し", string.IsNullOrEmpty(none.Code) ? "無し" : "**返った**");

                r.Step("(4)（対照）秘密を持つクライアントは、同意した後、prompt=none に認可コードを返す（記録した同意で飛ばす）");

                AuthZResponse confFirst = await client.AuthorizeAndGrantAsync(PublicClientConsentTests.Parameters(conf, "state-rt5551d", null));

                Assert.False(string.IsNullOrEmpty(confFirst.Code), "前提: 秘密を持つクライアントで同意して認可コードが返ること（" + confFirst.ToString() + "）");

                AuthZResponse confNone = await client.AuthorizeAsync(PublicClientConsentTests.Parameters(conf, "state-rt5551e", "none"));

                r.Verify("秘密を持つクライアントの prompt=none には、認可コードが返る", !string.IsNullOrEmpty(confNone.Code),
                    "code あり", string.IsNullOrEmpty(confNone.Code) ? "**無し**（" + confNone.ToString() + "）" : "あり（値は伏せる）");

                r.Done();
            }
        }

        /// <summary>認可要求のパラメタ（S256 の PKCE 付きの認可コード）</summary>
        private static Dictionary<string, string> Parameters(ClientRegistration reg, string state, string prompt)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid email" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "code_challenge", PublicClientConsentTests.PkceChallenge },
                { "code_challenge_method", "S256" },
                { "prompt", prompt }
            };
        }
    }
}
