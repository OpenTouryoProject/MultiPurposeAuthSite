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
//* クラス名        ：MtlsClientAuthEndpointsTests
//* クラス日本語名  ：RT-461 /token 以外の口の、tls_client_auth のクライアント認証（RFC 8705 §2）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/04  玄人 幸道         新規（#461）
//*  2026/12/08  玄人 幸道         RT-501.3（fapi_ciba の CIBA のトークン要求を tls_client_auth で認証する）を足した（#501）
//*  2026/12/09  玄人 幸道         クラスのコメントの RFC 7662 §2.1 の引き方を直した（「何らかの認可」を求めるだけ。#505）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Fapi;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-461. **`/token`・`/device_authz` 以外のクライアント認証の口も、`tls_client_auth`（証明書）で認証できる**。
    /// </summary>
    /// <remarks>
    /// **RFC 8705 §2 の mTLS のクライアント認証は、トークン エンドポイントに限らない**
    /// （クライアント認証を行う口すべてに使える。PAR は RFC 9126 §2、CIBA は CIBA Core 1.0 §7.1、
    /// 失効は RFC 7009 §2.1 が、トークン エンドポイントと同じクライアント認証を求める。照会は RFC 7662 §2.1 が「何らかの認可」を求め、
    /// MPAS がトークン エンドポイントと同じクライアント認証にしている。#239・#505）。
    /// **以前は、証明書で認証することを `/token`・`/device_authz` でしか測っていなかった。**
    ///
    /// | | 口 | 登録 |
    /// |---|---|---|
    /// | **`RT-461.1`** | `/par` | `TestClient2_2`（fapi2・`tls_client_auth`） |
    /// | **`RT-461.2`** | `/ciba_authz` | `TestClient4_7`（fapi_ciba・`tls_client_auth`。種データ） |
    /// | **`RT-461.3`** | `/introspect` | `TestClient_42`（normal・`tls_client_auth`） |
    /// | **`RT-461.4`** | `/revoke` | `TestClient_42`（normal・`tls_client_auth`） |
    ///
    /// **どれも、登録した Subject の証明書で通り、Subject の違う証明書では `invalid_client` になる**ことを測る。
    /// **既定では net10.0 版だけを測る**（`MtlsTests` と同じ前提）。**net48 版は `-NetFxMtls` のときだけ**で、
    /// **`test.ps1` が、これらの口にも IIS Express にクライアント証明書を求めさせる**（掛けていない口には証明書が渡らない）。
    /// </remarks>
    public class MtlsClientAuthEndpointsTests : TargetTestBase
    {
        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public MtlsClientAuthEndpointsTests(ITestOutputHelper output) : base(output) { }

        #region RT-461.1 /par

        /// <summary>RT-461.1 /par は tls_client_auth で認証できる</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTests.MtlsTargets), MemberType = typeof(MtlsTests))]
        public async Task RT46101_parはtls_client_authで認証できる(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient2_2);

                TestReport r = this.Report("RT-461.1",
                    "`/par` は、`tls_client_auth` の登録を、登録した Subject の証明書で認証する（違う Subject では `invalid_client`）",
                    "**PAR の口は、トークン エンドポイントと同じクライアント認証を行う**（RFC 9126 §2）。"
                    + "**以前は、証明書での認証を `/token`・`/device_authz` でしか測っていなかった**（#461）。",
                    "RFC 8705 §2.1 / RFC 9126 §2 / #461");

                r.Target("POST /par（client_name=" + KnownClients.TestClient2_2 + "。fapi2・tls_client_auth。client_secret は送らない）");

                r.Step("(1) Subject が一致する証明書を添えて、POST /par");

                JsonResponse matched;

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                {
                    matched = await client.PostWithCertificateAsync("/par", MtlsClientAuthEndpointsTests.ParForm(reg), cert);
                }

                r.VerifyEqual("HTTP 201（RFC 9126 §2.2）", "201", ((int)matched.StatusCode).ToString());

                string requestUri = matched.String("request_uri");

                r.Verify("request_uri が返る", !string.IsNullOrEmpty(requestUri),
                    "あり", string.IsNullOrEmpty(requestUri) ? "**無い**（" + matched.ToString() + "）" : "あり");

                r.Step("(2)（対照）Subject が違う証明書を添えて、POST /par");

                JsonResponse other;

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, MtlsTests.OtherSubjectDn))
                {
                    other = await client.PostWithCertificateAsync("/par", MtlsClientAuthEndpointsTests.ParForm(reg), cert);
                }

                r.VerifyEqual("error は invalid_client（RFC 6749 §5.2）", "invalid_client", other.Error ?? "（無い）");

                r.Verify("request_uri は返らない", string.IsNullOrEmpty(other.String("request_uri")),
                    "返らない", string.IsNullOrEmpty(other.String("request_uri")) ? "返らない" : "**返った**");

                r.Done();
            }
        }

        /// <summary>fapi2 の PAR のフォーム（client_secret は送らない）</summary>
        /// <param name="reg">ClientRegistration</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> ParForm(ClientRegistration reg)
        {
            return new Dictionary<string, string>()
            {
                { "client_id", reg.ClientId },
                { "response_type", "code" },
                { "scope", "openid" },
                { "redirect_uri", reg.RedirectUri },
                { "state", "state-rt461-1" },
                //  **fapi2 の登録は、S256 の PKCE 無しの PAR を断る**（FAPI 2.0 Security Profile §5.3.2.2。#366）。値は RFC 7636 Appendix B
                { "code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" },
                { "code_challenge_method", "S256" }
            };
        }

        #endregion

        #region RT-461.2 /ciba_authz

        /// <summary>RT-461.2 /ciba_authz は tls_client_auth で認証できる</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTests.MtlsTargets), MemberType = typeof(MtlsTests))]
        public async Task RT46102_ciba_authzはtls_client_authで認証できる(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient4_7);

                TestReport r = this.Report("RT-461.2",
                    "`/ciba_authz` は、`tls_client_auth` の登録を、登録した Subject の証明書で認証する（違う Subject では `invalid_client`）",
                    "**CIBA の口は、トークン エンドポイントと同じクライアント認証を行う**（CIBA Core 1.0 §7.1 の MUST）。"
                    + "**居ない利用者を指す署名した要求を送る**ので、認証を通れば `unknown_user_id` になる（利用者に通知しない。`RT-408.2` と同じ測り方）。",
                    "RFC 8705 §2.1 / CIBA Core 1.0 §7.1・§13 / #461");

                r.Target("POST /ciba_authz（client_name=" + KnownClients.TestClient4_7
                    + "。fapi_ciba・tls_client_auth。ES256 で署名した要求。login_hint は居ない利用者）");

                r.Step("(1) Subject が一致する証明書を添えて、POST /ciba_authz");

                JsonResponse matched;

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                {
                    matched = await client.PostWithCertificateAsync("/ciba_authz",
                        await MtlsClientAuthEndpointsTests.CibaFormAsync(client, reg), cert);
                }

                r.VerifyEqual("クライアント認証と署名の検証を通り、居ない利用者なので unknown_user_id（CIBA Core 1.0 §13）",
                    "unknown_user_id", matched.Error ?? "（無い）");

                r.Step("(2)（対照）Subject が違う証明書を添えて、POST /ciba_authz");

                JsonResponse other;

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, MtlsTests.OtherSubjectDn))
                {
                    other = await client.PostWithCertificateAsync("/ciba_authz",
                        await MtlsClientAuthEndpointsTests.CibaFormAsync(client, reg), cert);
                }

                r.VerifyEqual("error は invalid_client（CIBA Core 1.0 §13）", "invalid_client", other.Error ?? "（無い）");

                r.Done();
            }
        }

        /// <summary>RT-501.3 fapi_ciba の CIBA のトークン要求は、tls_client_auth で認証できる</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTests.MtlsTargets), MemberType = typeof(MtlsTests))]
        public async Task RT50103_fapi_cibaのCIBAのトークン要求はtls_client_authで認証できる(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient4_7);

                TestReport r = this.Report("RT-501.3",
                    "fapi_ciba の `tls_client_auth` の登録は、CIBA のトークン要求を証明書で認証し、`auth_req_id` を引くところまで進む（`unauthorized_client` にならない）",
                    "**fapi_ciba の登録は、クライアント認証を MTLS か `private_key_jwt` に限る**（FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14）。"
                    + "**#501 で CIBA の行を `private_key_jwt`・mTLS の 2 行に分けた**ので、mTLS の行もトークン要求で測る（`/ciba_authz` は `RT-461.2`）。"
                    + "**証明書に縛れるので、DPoP の証明は添えない**（#502）。発行していない `auth_req_id` を引くので、利用者に通知しない。",
                    "FAPI-CIBA §5.2.2 / FAPI 1.0 Advanced §5.2.2 / RFC 8705 §2.1 / #501");

                r.Target("POST /token（grant_type=ciba。発行していない auth_req_id。client_name=" + KnownClients.TestClient4_7
                    + "。fapi_ciba・tls_client_auth）");

                r.Step("(1) Subject が一致する証明書を添えて、POST /token");

                JsonResponse res;

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                {
                    res = await client.PostWithCertificateAsync("/token", new Dictionary<string, string>()
                    {
                        { "grant_type", "urn:openid:params:grant-type:ciba" },
                        { "auth_req_id", "rt501-" + Guid.NewGuid().ToString("N") },
                        { "client_id", reg.ClientId }
                    }, cert);
                }

                r.VerifyEqual("認証と登録種別の判定を越え、発行していない auth_req_id なので invalid_grant（CIBA Core 1.0 §11）",
                    "invalid_grant", res.Error ?? "（無い）");

                r.Done();
            }
        }

        /// <summary>CIBA の署名した要求のフォーム（居ない利用者を指す。client_secret は送らない）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">ClientRegistration</param>
        /// <returns>フォーム</returns>
        private static async Task<Dictionary<string, string>> CibaFormAsync(IdPClient client, ClientRegistration reg)
        {
            //  login_hint は既定のまま（居ない利用者）。**jti は毎回変わる**ので、2 回目の要求も使い回しで断られない。
            string request = await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId, new Dictionary<string, object>());

            return new Dictionary<string, string>()
            {
                { "client_id", reg.ClientId },
                { "request", request }
            };
        }

        #endregion

        #region RT-461.3 /introspect

        /// <summary>RT-461.3 /introspect は tls_client_auth で認証できる</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTests.MtlsTargets), MemberType = typeof(MtlsTests))]
        public async Task RT46103_introspectはtls_client_authで認証できる(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_42);

                TestReport r = this.Report("RT-461.3",
                    "`/introspect` は、`tls_client_auth` の登録を、登録した Subject の証明書で認証する（違う Subject では `invalid_client`）",
                    "**照会の口は、保護された資源として呼び出し元を認証する**（RFC 7662 §2.1。クライアント認証で行う）。",
                    "RFC 8705 §2.1 / RFC 7662 §2.1・§2.3 / #461");

                r.Target("POST /introspect（client_name=" + KnownClients.TestClient_42
                    + "。normal・tls_client_auth。client_credentials で取ったトークンを照会する）");

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                {
                    r.Step("(1) 証明書で認証して、client_credentials でトークンを取る");

                    string accessToken = await MtlsClientAuthEndpointsTests.ClientCredentialsAsync(client, reg, cert);

                    r.Step("(2) Subject が一致する証明書を添えて、POST /introspect");

                    JsonResponse matched = await client.PostWithCertificateAsync("/introspect",
                        MtlsClientAuthEndpointsTests.TokenForm(reg, accessToken), cert);

                    r.VerifyEqual("HTTP 200", "200", ((int)matched.StatusCode).ToString());
                    r.VerifyEqual("active は true（RFC 7662 §2.2）", "true", (matched.String("active") ?? "（無い）").ToLower());

                    r.Step("(3)（対照）Subject が違う証明書を添えて、POST /introspect");

                    JsonResponse other;

                    using (X509Certificate2 otherCert = TestCertificate.ForTarget(client.Target, MtlsTests.OtherSubjectDn))
                    {
                        other = await client.PostWithCertificateAsync("/introspect",
                            MtlsClientAuthEndpointsTests.TokenForm(reg, accessToken), otherCert);
                    }

                    r.VerifyEqual("error は invalid_client（RFC 7662 §2.3）", "invalid_client", other.Error ?? "（無い）");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-461.4 /revoke

        /// <summary>RT-461.4 /revoke は tls_client_auth で認証できる</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTests.MtlsTargets), MemberType = typeof(MtlsTests))]
        public async Task RT46104_revokeはtls_client_authで認証できる(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_42);

                TestReport r = this.Report("RT-461.4",
                    "`/revoke` は、`tls_client_auth` の登録を、登録した Subject の証明書で認証する（違う Subject では `invalid_client`）",
                    "**失効の口は、秘密を持つクライアントを認証する**（RFC 7009 §2.1）。"
                    + "**断られた要求では、トークンは失効しない**（対照を先に送り、その後に照会で確かめる）。",
                    "RFC 8705 §2.1 / RFC 7009 §2.1・§2.2.1 / #461");

                r.Target("POST /revoke（client_name=" + KnownClients.TestClient_42
                    + "。normal・tls_client_auth。client_credentials で取ったトークンを失効させる）");

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                {
                    r.Step("(1) 証明書で認証して、client_credentials でトークンを取る");

                    string accessToken = await MtlsClientAuthEndpointsTests.ClientCredentialsAsync(client, reg, cert);

                    r.Step("(2)（対照）Subject が違う証明書を添えて、POST /revoke");

                    JsonResponse other;

                    using (X509Certificate2 otherCert = TestCertificate.ForTarget(client.Target, MtlsTests.OtherSubjectDn))
                    {
                        other = await client.PostWithCertificateAsync("/revoke",
                            MtlsClientAuthEndpointsTests.TokenForm(reg, accessToken), otherCert);
                    }

                    r.VerifyEqual("error は invalid_client（RFC 7009 §2.2.1）", "invalid_client", other.Error ?? "（無い）");

                    r.Step("(3) Subject が一致する証明書を添えて、POST /revoke");

                    JsonResponse matched = await client.PostWithCertificateAsync("/revoke",
                        MtlsClientAuthEndpointsTests.TokenForm(reg, accessToken), cert);

                    r.VerifyEqual("HTTP 200（RFC 7009 §2.2）", "200", ((int)matched.StatusCode).ToString());

                    r.Step("(4) 照会して、失効したことを確かめる");

                    JsonResponse introspected = await client.PostWithCertificateAsync("/introspect",
                        MtlsClientAuthEndpointsTests.TokenForm(reg, accessToken), cert);

                    r.VerifyEqual("active は false（RFC 7662 §2.2）", "false", (introspected.String("active") ?? "（無い）").ToLower());
                }

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>証明書で認証して、client_credentials でアクセス トークンを取る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">ClientRegistration</param>
        /// <param name="cert">クライアント証明書</param>
        /// <returns>アクセス トークン</returns>
        private static async Task<string> ClientCredentialsAsync(
            IdPClient client, ClientRegistration reg, X509Certificate2 cert)
        {
            JsonResponse token = await client.TokenWithCertificateAsync(new Dictionary<string, string>()
            {
                { "grant_type", "client_credentials" },
                { "client_id", reg.ClientId }
            }, cert);

            Assert.False(string.IsNullOrEmpty(token.AccessToken),
                "前提: client_credentials でトークンが取れること（" + token.ToString() + "）");

            return token.AccessToken;
        }

        /// <summary>照会・失効のフォーム（client_secret は送らない）</summary>
        /// <param name="reg">ClientRegistration</param>
        /// <param name="accessToken">アクセス トークン</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> TokenForm(ClientRegistration reg, string accessToken)
        {
            return new Dictionary<string, string>()
            {
                { "client_id", reg.ClientId },
                { "token", accessToken },
                { "token_type_hint", "access_token" }
            };
        }

        #endregion
    }
}
