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
//* クラス名        ：PublicClientParTests
//* クラス日本語名  ：RT-507 秘密を持たないクライアントの PAR
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/09  玄人 幸道         新規（#507）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-507. **秘密を持たないクライアント（SPA・ネイティブ アプリ。PKCE で引き換える）は、`client_id` だけで PAR に要求を預けられる**。
    /// </summary>
    /// <remarks>
    /// **RFC 9126 §2 は、PAR の口のクライアント認証を、トークン エンドポイントと同じ規則（RFC 6749 §2.3）に従わせる。**
    /// **トークン エンドポイントは、資格情報を持たないクライアントの認可コードを PKCE だけで引き換える**ので、PAR の口も認証を求めない。
    /// **以前は `invalid_client`（401）で断っていた**ので、Discovery の PAR の口を既定で使うライブラリ（Duende.IdentityModel.OidcClient など）が、
    /// 秘密を持たないクライアントでサインインできなかった（#507。OpenTouryo#762 の、部品を使わない CLI の E2E で見つかった）。
    ///
    /// - **証明は、預ける要求の PKCE**（S256・plain）。**トークン エンドポイントと同じ表（`ClientModePolicy`）で突き合わせる**ので、
    ///   **PKCE の無い要求は `unauthorized_client` で断る**（引き換えられない code を預けない）
    /// - **秘密を持つクライアントは、従来どおり認証が要る**（対照）
    /// </remarks>
    public class PublicClientParTests : TargetTestBase
    {
        /// <summary>RFC 7636 附録 B の code_verifier</summary>
        private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>RFC 7636 附録 B の code_challenge（S256）</summary>
        private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public PublicClientParTests(ITestOutputHelper output) : base(output) { }

        #region RT-507.1

        /// <summary>RT-507.1 秘密を持たないクライアントは、client_id だけで PAR に預け、PKCE で引き換えられる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50701_秘密を持たないクライアントはclient_idだけでPARに預けられる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-507.1",
                    "**秘密を持たないクライアント（normal・device）は、`client_id` だけ（秘密も証明も無し）で、PKCE（S256）付きの要求を PAR に預けられ、その `request_uri` で認可コードを取り、`code_verifier` で引き換えられる**",
                    "**RFC 9126 §2 は、PAR の口のクライアント認証を、トークン エンドポイントと同じ規則（RFC 6749 §2.3）に従わせる。**"
                    + "**トークン エンドポイントは、資格情報を持たないクライアントの認可コードを PKCE だけで引き換える。**"
                    + "**以前は `invalid_client`（`Invalid credential.`）で断っていた**（#507）。",
                    "RFC 9126 §2 / RFC 6749 §2.3 / RFC 7636 §4.3 / #507");

                r.Target("POST /par（client_id だけ。client_secret も鍵も無いクライアント）→ GET /authorize?request_uri → POST /token（code_verifier）");

                int n = 1;

                foreach (string name in new string[] { KnownClients.AuthenticationDeviceWeb, KnownClients.DeviceClient })
                {
                    ClientRegistration pub = Flows.Registration(client, name);

                    r.Step("(" + (n++) + ") " + name + " で、PKCE（S256）付きの要求を PAR に預け、認可コードを引き換える");

                    AuthZResponse authz = await PublicClientParTests.ViaParAsync(client, pub, true);

                    r.Verify(name + " : 認可コードが返る（PAR が預かった）", !string.IsNullOrEmpty(authz.Code),
                        "返る", string.IsNullOrEmpty(authz.Code) ? "**返らない**（" + authz.ToString() + "）" : "返る");

                    Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが取得できること（" + authz.ToString() + "）");

                    JsonResponse token = await client.TokenAsync(new Dictionary<string, string>()
                    {
                        { "grant_type", "authorization_code" },
                        { "code", authz.Code },
                        { "client_id", pub.ClientId },
                        { "code_verifier", PublicClientParTests.Verifier },
                        { "redirect_uri", pub.RedirectUri }
                    });

                    r.VerifyEqual(name + " : 引き換え : HTTP 200", "200", ((int)token.StatusCode).ToString());

                    r.Verify(name + " : access_token が返る", !string.IsNullOrEmpty(token.AccessToken),
                        "返る", string.IsNullOrEmpty(token.AccessToken) ? "**返らない**" : "返る（値は伏せる）");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-507.2

        /// <summary>RT-507.2 PKCE の無い要求は預けず、秘密を持つクライアントは秘密が要る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT50702_PKCEの無い要求と秘密を持つクライアントの秘密なしは断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-507.2",
                    "**秘密を持たないクライアントでも、PKCE の無い要求は PAR が預からない（`unauthorized_client`）。秘密を持つクライアントは、秘密なしでは預けられない（`invalid_client`）**",
                    "**秘密を持たないクライアントの証明は、預ける要求の PKCE で、トークン エンドポイントと同じ表（`ClientModePolicy`）に突き合わせる**（#507。#503 の判定）。"
                    + "**PKCE が無ければ、引き換えのときに証明が無い**ので、表のどの行にも当たらない（RFC 6749 §5.2 の `unauthorized_client`。RFC 9126 §2.3 はトークン エンドポイントのエラーに従う）。"
                    + "**秘密を持つクライアントは、RFC 6749 §2.3 の認証ができるので、従来どおり求める**（RFC 9126 §2）。",
                    "RFC 9126 §2 / RFC 9126 §2.3 / RFC 6749 §5.2 / #503 / #507");

                ClientRegistration pub = Flows.Registration(client, KnownClients.AuthenticationDeviceWeb);
                ClientRegistration confidential = Flows.Registration(client, KnownClients.TestClient);

                r.Target("POST /par（秘密を持たない " + KnownClients.AuthenticationDeviceWeb + "、秘密を持つ " + KnownClients.TestClient + "。どちらも client_id だけ）");

                r.Step("(1) 秘密を持たないクライアントが、PKCE の無い要求を預ける");

                AuthZResponse noPkce = await PublicClientParTests.ViaParAsync(client, pub, false);

                r.VerifyEqual("PKCE なし : HTTP 400", "400", ((int)noPkce.StatusCode).ToString());
                r.VerifyEqual("PKCE なし : unauthorized_client", "unauthorized_client", noPkce.Error ?? "（無い）");

                r.Step("(2) 秘密を持つクライアントが、秘密を付けずに（PKCE 付きで）預ける");

                AuthZResponse noSecret = await PublicClientParTests.ViaParAsync(client, confidential, true);

                r.VerifyEqual("秘密なし : HTTP 401", "401", ((int)noSecret.StatusCode).ToString());
                r.VerifyEqual("秘密なし : invalid_client", "invalid_client", noSecret.Error ?? "（無い）");

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>client_id だけで PAR に預け、認可コードを取る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="pkce">PKCE（S256）を付けるか</param>
        /// <returns>AuthZResponse（PAR が預からなければ、PAR の応答のエラーを入れたもの）</returns>
        private static Task<AuthZResponse> ViaParAsync(IdPClient client, ClientRegistration reg, bool pkce)
        {
            return Flows.AuthorizeCodeViaParAsync(
                client, reg, scope: "openid email", state: "state-rt507", nonce: "nonce-rt507",
                redirectUri: reg.RedirectUri,
                extra: pkce
                    ? new Dictionary<string, string>()
                    {
                        { "code_challenge", PublicClientParTests.Challenge },
                        { "code_challenge_method", "S256" }
                    }
                    : null);
        }

        #endregion
    }
}
