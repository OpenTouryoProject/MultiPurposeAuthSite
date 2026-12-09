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
//* クラス名        ：Fapi1PublicClientTests
//* クラス日本語名  ：RT-500 fapi1 の登録は、クライアント認証の無い（PKCE だけの）引き換えを断る（FAPI 1.0 Advanced §5.2.2 の 14・16）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/08  玄人 幸道         新規（#500）
//*  2026/12/09  玄人 幸道         fapi1 の認可コードを、/ros に預けた Request Object で取る（fapi1 は署名した Request Object が必須になった。#498）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-500. **fapi1 の登録は、クライアント認証の無い（PKCE の S256 だけの）認可コードの引き換えを断る**。
    /// </summary>
    /// <remarks>
    /// **FAPI 1.0 Advanced §5.2.2 の 16 はパブリック クライアントを認めず、14 はクライアント認証を MTLS か `private_key_jwt` に限る。**
    /// **以前は `ClientModePolicy` の「認可コード × PKCE（S256）だけ」の行が fapi1 も通していた**
    /// （#224 で水準の比較を表に移したときに引き継いだ行。#496 の棚卸しで見つけた）。
    ///
    /// - クライアントは `FAPI1_Client`（fapi1。認証の方法を明示していないので、PKCE だけの認証を受ける）
    /// - **DPoP の証明は添える**（fapi1 は送信者に縛れない要求も断る。#499。断る理由を登録種別の判定に絞るため）
    /// - **対照は normal の登録**（同じ PKCE だけの引き換えが通る。表の行そのものは残っている）。device の登録は `FA-3.1` が測る
    /// - `private_key_jwt` の fapi1 が引き換えられることは `FA-1.1`・`RT-499.1` が測る
    /// </remarks>
    public class Fapi1PublicClientTests : TargetTestBase
    {
        /// <summary>code_verifier（RFC 7636 Appendix B）</summary>
        private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>Verifier の S256（RFC 7636 Appendix B）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public Fapi1PublicClientTests(ITestOutputHelper output) : base(output) { }

        #region RT-500.1

        /// <summary>RT-500.1 fapi1 の PKCE だけの引き換えは unauthorized_client で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50001_fapi1のPKCEだけの引き換えは断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-500.1",
                    "**fapi1 の登録は、クライアント認証の無い（PKCE の S256 だけの）認可コードの引き換えを `unauthorized_client` で断る。normal の登録は同じ引き換えで通る**",
                    "**FAPI 1.0 Advanced はパブリック クライアントを認めず（§5.2.2 の 16）、クライアント認証を MTLS か private_key_jwt に限る（同 14）。**"
                    + "**以前は PKCE の S256 だけの行が fapi1 も通していた**（#224 で引き継いだ行）。",
                    "FAPI 1.0 Advanced §5.2.2 / #500");

                ClientRegistration fapi1 = Flows.Registration(client, KnownClients.Fapi1Client);
                ClientRegistration normal = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("POST /token（grant_type=authorization_code。client_id と code_verifier だけ。"
                    + KnownClients.Fapi1Client + "（fapi1）・対照=" + KnownClients.MvcSample + "（normal））");

                r.Step("(1) fapi1 : PKCE（S256）・JARM で認可コードを得て、client_id と code_verifier だけで引き換える（DPoP の証明は添える）");

                string code = await Fapi1PublicClientTests.CodeAsync(client, fapi1, jarm: true);

                Assert.False(string.IsNullOrEmpty(code), "前提: fapi1 の登録が認可コードを得られること");

                JsonResponse rejected = await client.TokenWithDPoPAsync(Fapi1PublicClientTests.PkceOnlyForm(fapi1, code));

                r.VerifyEqual("unauthorized_client", "unauthorized_client", rejected.Error ?? "（無い）");
                r.Verify("断る理由は、この登録に許されない経路であること（error_description）",
                    (rejected.ErrorDescription ?? "").Contains("not allowed to use this flow"),
                    "… not allowed to use this flow.", rejected.ErrorDescription ?? "（無い）");
                r.Verify("トークンを出さない", string.IsNullOrEmpty(rejected.AccessToken),
                    "出さない", string.IsNullOrEmpty(rejected.AccessToken) ? "出さない" : "**出した**");

                r.Step("(2) 対照 : normal の登録は、同じ形の引き換えで通る");

                string normalCode = await Fapi1PublicClientTests.CodeAsync(client, normal, jarm: false);

                Assert.False(string.IsNullOrEmpty(normalCode), "前提: normal の登録が認可コードを得られること");

                JsonResponse accepted = await client.TokenAsync(Fapi1PublicClientTests.PkceOnlyForm(normal, normalCode));

                r.VerifyEqual("normal : HTTP 200", "200", ((int)accepted.StatusCode).ToString());

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>PKCE（S256）で認可コードを得る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="jarm">JARM で要求するか（fapi1 は JARM の要求だけを受ける。#381）</param>
        /// <returns>認可コード（得られなければ null）</returns>
        private static async Task<string> CodeAsync(IdPClient client, ClientRegistration reg, bool jarm)
        {
            Dictionary<string, string> pkce = new Dictionary<string, string>()
            {
                { "code_challenge", Fapi1PublicClientTests.Challenge },
                { "code_challenge_method", "S256" }
            };

            //  **jarm は fapi1 の登録**：署名した Request Object を伴わない認可要求を断るので、/ros に預けてから認可する（FAPI 1.0 Advanced §5.2.2 の 1。#498）。
            AuthZResponse authz = (jarm
                ? await Flows.AuthorizeCodeViaRosAsync(client, reg, redirectUri: reg.RedirectUri, extra: Flows.WithJarm(pkce))
                : await Flows.AuthorizeCodeAsync(client, reg, redirectUri: reg.RedirectUri, extra: pkce)).Unwrap();

            return authz.Code;
        }

        /// <summary>PKCE だけの引き換えのフォーム（client_secret・client_assertion を送らない）</summary>
        /// <param name="reg">クライアント</param>
        /// <param name="code">認可コード</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> PkceOnlyForm(ClientRegistration reg, string code)
        {
            return new Dictionary<string, string>()
            {
                { "grant_type", "authorization_code" },
                { "code", code },
                { "client_id", reg.ClientId },
                { "code_verifier", Fapi1PublicClientTests.Verifier },
                { "redirect_uri", reg.RedirectUri }
            };
        }

        #endregion
    }
}
