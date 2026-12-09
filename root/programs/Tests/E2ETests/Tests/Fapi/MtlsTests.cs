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
//* クラス名        ：MtlsTests
//* クラス日本語名  ：FA mTLS（クライアント証明書）で認証する経路（#226）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/22  玄人 幸道         新規（#226 : mTLS の経路を E2E で確かめる）
//*  2026/09/23  玄人 幸道         FA-6.4（cnf の形式と、/userinfo での照合）を追加
//*  2026/09/26  玄人 幸道         fapi2 でも refresh_token が発行される期待に改めた（#239 の段階 3）
//*  2026/09/29  玄人 幸道         FA-6.5（mTLS で refresh_token を使える）を追加（#245 の段階 1）
//*  2026/11/04  玄人 幸道         クライアント名を改めた（TestClient1〜4・6。TestClient5 は種データの TestClient_36 へ移した）
//*  2026/11/13  玄人 幸道         fapi2 の認可要求に S256 の PKCE を付け、交換に code_verifier を送る（fapi2 は PKCE 無しを断るようになった。#366）
//*  2026/12/09  玄人 幸道         認可コードを PAR に（登録の Subject の証明書で認証して）預けてから取る（fapi2 は PAR が必須になった。#497）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Fapi
{
    /// <summary>
    /// FA-6. mTLS（クライアント証明書。RFC 8705 の tls_client_auth）で認証する経路。
    /// </summary>
    /// <remarks>
    /// **既定では net10.0 版だけを測る。** サーバにクライアント証明書を受け付けさせるため、
    /// test.ps1 -Launch が、テスト専用のフック（Tests/MtlsTestHook）を net10.0 版にだけ読ませる
    /// （アプリのコードは変えない）。証明書はその場で作る自己署名のもので、ストアには入れない。
    ///
    /// **net48 版（IIS Express）は、準備だけを手動で行い、-NetFxMtls を付けて回す**（14_TESTING.md）。
    /// IIS は自己署名の証明書をアプリより前で 403.16 として断るため、テスト用 CA を
    /// コンピューターの信頼されたルートに入れ（管理者権限）、その CA が発行した証明書を CurrentUser\My に置く。
    /// -NetFxMtls を付けなければ、net48 版のケースは作らない（Skip にもしない）。
    ///
    /// クライアントは、FAPI2_Client（fapi2）を写して Subject をテスト専用の値にした TestClient2_2 / TestClient2_3
    /// （雛形の FAPI1_Client / FAPI2_Client は同じ Subject を共有しているので使わない）。
    /// </remarks>
    public class MtlsTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public MtlsTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>Subject が一致しない証明書の Subject（net48 版では、これもテスト用 CA が発行したものを用意する）</summary>
        public const string OtherSubjectDn = "CN=mpas-e2e-mtls-other";

        /// <summary>
        /// 測る対象 : net10.0 版と、-NetFxMtls のときだけ net48 版
        /// </summary>
        /// <remarks>
        /// net48 版は準備（テスト用 CA）が要るので、既定ではケースを作らない。
        /// **作ってから Skip にすると、毎回の通しに Skip が並び、他の Skip が見えにくくなる**（14_TESTING.md 5 節）。
        /// </remarks>
        public static IEnumerable<object[]> MtlsTargets
        {
            get
            {
                yield return new object[] { TestEnv.CoreKey };

                if (Environment.GetEnvironmentVariable("MPAS_NETFX_MTLS") == "true")
                {
                    yield return new object[] { TestEnv.NetFxKey };
                }
            }
        }

        #region 補助

        /// <summary>対象のサイトがクライアント証明書を受け付けていなければ Skip する</summary>
        /// <param name="target">テスト対象</param>
        /// <remarks>
        /// **`RT-307.15`（動的登録 × `tls_client_auth`）も、同じ前提で測る**ので
        /// **アセンブリ内に公開してある**（#307 の段階 3）。
        /// </remarks>
        internal static void SkipIfNoMtls(TargetInfo target)
        {
            string key = target.Key == TestEnv.NetFxKey ? "MPAS_NETFX_MTLS" : "MPAS_CORE_MTLS";

            Skip.If(Environment.GetEnvironmentVariable(key) != "true",
                target.DisplayName + " がクライアント証明書を受け付けていません"
                + "（test.ps1 -Launch のときだけ受け付けさせる。net48 版は -NetFxMtls も要る。#226）。");
        }

        /// <summary>RFC 7636 Appendix B の code_verifier</summary>
        private const string PkceVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        /// <summary>PkceVerifier の S256（RFC 7636 Appendix B）</summary>
        private const string PkceChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        /// <summary>認可コードを取り、クライアント証明書を添えて交換する（client_secret なし）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">ClientRegistration</param>
        /// <param name="certificate">クライアント証明書（null なら添えない）</param>
        /// <returns>トークン応答</returns>
        /// <remarks>
        /// **S256 の PKCE を付ける** — **fapi2 の登録は、PKCE 無しの認可要求を断る**（FAPI 2.0 Security Profile §5.3.2.2。#366）。
        /// **交換には `code_verifier` も送る**（PKCE と mTLS の併用。ANALYSIS-IdP.md の N1）。
        /// </remarks>
        private static async Task<JsonResponse> CodeWithCertificateAsync(
            IdPClient client, ClientRegistration reg, X509Certificate2 certificate)
        {
            //  **PAR に預けてから認可する**（fapi2 は、PAR を使わない認可要求を断る。FAPI 2.0 Security Profile §5.3.2.2 の 3。#497）。
            //    **PAR の口は、登録の Subject の証明書で認証する**。**交換で添える証明書（certificate）とは別に作る**
            //    （FA-6.2 は、交換で証明書を添えない・違えることを測るため）。
            AuthZResponse authz;

            using (X509Certificate2 parCert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
            {
                authz = await Flows.AuthorizeCodeViaParAsync(client, reg, certificate: parCert, redirectUri: reg.RedirectUri,
                    extra: new Dictionary<string, string>()
                    {
                        { "code_challenge", MtlsTests.PkceChallenge },
                        { "code_challenge_method", "S256" }
                    });
            }

            Assert.False(string.IsNullOrEmpty(authz.Code),
                "前提: 認可コードが取得できること（error=" + (authz.Error ?? "なし") + "）");

            return await client.TokenWithCertificateAsync(new Dictionary<string, string>()
            {
                { "grant_type", "authorization_code" },
                { "code", authz.Code },
                { "client_id", reg.ClientId },
                { "redirect_uri", reg.RedirectUri },
                { "code_verifier", MtlsTests.PkceVerifier }
            }, certificate);
        }

        /// <summary>応答に sub が入っているか</summary>
        /// <param name="res">JsonResponse</param>
        /// <returns>入っていれば true</returns>
        private static bool HasSub(JsonResponse res)
        {
            return res.Json.ValueKind == JsonValueKind.Object
                && res.Json.TryGetProperty("sub", out JsonElement _);
        }

        /// <summary>結果の表現（トークンの値は出さない）</summary>
        /// <param name="token">JsonResponse</param>
        /// <returns>文字列</returns>
        private static string Outcome(JsonResponse token)
        {
            return string.IsNullOrEmpty(token.AccessToken)
                ? "拒否（HTTP " + (int)token.StatusCode + " / error=" + (token.Error ?? "なし") + "）"
                : "トークンが返った";
        }

        #endregion

        /// <summary>FA-6.1 fapi2 は mTLS の認可コードで通る</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTargets))]
        public async Task FA0601_fapi2はmTLSの認可コードで通る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient2_2);

                TestReport r = this.Report("FA-6.1",
                    "client_mode=fapi2 のクライアントは、mTLS（Subject が一致する証明書）の認可コードで通る",
                    "**fapi2 を通すのは、ClientModePolicy の表の「認可コード × mTLS」の行だけ。**"
                    + "FA-2.1 は client_secret / PKCE では通らないことを測っており、"
                    + "本テストは**その対照（通る側）**。"
                    + "net48 版は -NetFxMtls のときだけ（14_TESTING.md）。",
                    "RFC 8705 §2.1（tls_client_auth）/ FAPI 2.0 / #226");

                r.Target("client_name=" + KnownClients.TestClient2_2
                    + "（FAPI2_Client の写し。Subject をテスト専用の値にしたもの。test.ps1 が差し込む）");

                r.Step("認可コードを取り、Subject が一致する自己署名の証明書を添えて交換する（client_secret は送らない）");

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                {
                    JsonResponse token = await MtlsTests.CodeWithCertificateAsync(client, reg, cert);

                    r.Verify("トークンが返る",
                        !string.IsNullOrEmpty(token.AccessToken),
                        "トークンが返る", MtlsTests.Outcome(token));

                    Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: トークンが返ること");

                    JsonElement claims = Jwt.Payload(token.AccessToken);

                    r.VerifyEqual("fapi クレームは登録どおり fapi2", "fapi2", Jwt.String(claims, "fapi") ?? "（無し）");

                    r.Verify("アクセス トークンに cnf が載る（証明書に紐づく）",
                        Jwt.Has(claims, "cnf"),
                        "cnf あり", Jwt.Has(claims, "cnf") ? "cnf あり" : "**無し**");

                    // **#239 の段階 3 で、mTLS / private_key_jwt なら fapi2 にも開いた。**
                    //   以前は「証明によらず normal だけ」だったので、発行もされなかった。
                    r.Verify("refresh_token が発行される（mTLS で更新できる証明）",
                        !string.IsNullOrEmpty(token.RefreshToken),
                        "発行される",
                        string.IsNullOrEmpty(token.RefreshToken) ? "**発行されない**" : "発行された（値は伏せる）");

                    r.Note("**#239 の段階 3 で、mTLS / private_key_jwt なら fapi1 / fapi2 にも開いた。**"
                        + "以前は「証明によらず normal だけ」だったので、発行もされなかった。"
                        + "**実際に更新できることは `FA-6.5` が測る**（#245 の段階 1）。");
                }

                r.Done();
            }
        }

        /// <summary>FA-6.2 証明書が無い・Subject が違うなら invalid_client</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTargets))]
        public async Task FA0602_証明書が無いかSubjectが違うならinvalid_client(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient2_2);

                TestReport r = this.Report("FA-6.2",
                    "mTLS のクライアントは、証明書が無い・Subject が一致しないと invalid_client（401）になる",
                    "**クライアント認証は、証明書の Subject と登録の tls_client_auth_subject_dn の一致で行う。**"
                    + "client_secret を送らず、証明書も一致しなければ、認証に失敗する（RFC 6749 §5.2 : invalid_client）。",
                    "RFC 8705 §2.1 / RFC 6749 §5.2 / #226");

                r.Target("client_name=" + KnownClients.TestClient2_2);

                r.Step("(1) 証明書を添えずに交換する");

                JsonResponse none = await MtlsTests.CodeWithCertificateAsync(client, reg, null);

                r.Verify("トークンを返さない", string.IsNullOrEmpty(none.AccessToken),
                    "返さない", MtlsTests.Outcome(none));
                r.VerifyEqual("HTTP 401", "401", ((int)none.StatusCode).ToString());
                r.VerifyEqual("エラーは invalid_client", "invalid_client", none.Error ?? "（無し）");

                r.Step("(2) Subject が違う証明書を添えて交換する");

                using (X509Certificate2 other = TestCertificate.ForTarget(client.Target, MtlsTests.OtherSubjectDn))
                {
                    JsonResponse mismatch = await MtlsTests.CodeWithCertificateAsync(client, reg, other);

                    r.Verify("トークンを返さない", string.IsNullOrEmpty(mismatch.AccessToken),
                        "返さない", MtlsTests.Outcome(mismatch));
                    r.VerifyEqual("HTTP 401", "401", ((int)mismatch.StatusCode).ToString());
                    r.VerifyEqual("エラーは invalid_client", "invalid_client", mismatch.Error ?? "（無し）");
                }

                r.Done();
            }
        }

        /// <summary>FA-6.3 登録種別が既知でない値なら、証明書が一致しても通さない</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTargets))]
        public async Task FA0603_登録種別が既知でない値なら証明書が一致しても通さない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient2_3);

                TestReport r = this.Report("FA-6.3",
                    "client_mode が既知でない値（fapi_1）のクライアントは、Subject が一致する証明書でも通らない",
                    "**既知でない登録値は、不正な登録として拒否する**（#224 の段階 2 の E）。"
                    + "以前は fapi2 とみなしていたので、**この経路（認可コード × mTLS）では通っていた**。"
                    + "FA-5.2（CIBA）は以前の扱いでも拒否されるため区別できず、違いが出るのはここだけ。",
                    "#224 / #226");

                r.Target("client_name=" + KnownClients.TestClient2_3
                    + "（TestClient2_2 と同じ Subject。登録種別だけ fapi_1＝書き間違い。test.ps1 が差し込む）");

                r.Step("(1) 認可リクエストを送る");

                AuthZResponse authz = await Flows.AuthorizeCodeAsync(client, reg, redirectUri: reg.RedirectUri);

                r.Verify("認可コードを発行しない", string.IsNullOrEmpty(authz.Code),
                    "発行しない", string.IsNullOrEmpty(authz.Code) ? "発行しない" : "**発行した**");
                r.VerifyEqual("エラーは unauthorized_client", "unauthorized_client", authz.Error ?? "（無し）");

                r.Step("(2) 証明書で認証できることを、トークン エンドポイント（client_credentials）で確かめる");

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                {
                    JsonResponse cc = await client.TokenWithCertificateAsync(new Dictionary<string, string>()
                    {
                        { "grant_type", "client_credentials" },
                        { "client_id", reg.ClientId },
                        { "scope", "profile" }
                    }, cert);

                    r.Verify("トークンを返さない", string.IsNullOrEmpty(cc.AccessToken),
                        "返さない", MtlsTests.Outcome(cc));

                    // invalid_client ではない ＝ 証明書による認証は通り、その後の登録種別の判定で断られた
                    r.VerifyEqual("エラーは unauthorized_client（認証は通っている）",
                        "unauthorized_client", cc.Error ?? "（無し）");

                    r.Verify("説明は「登録値が不正」",
                        (cc.ErrorDescription ?? "").Contains("is invalid"),
                        "The mode of this client (…) is invalid.", cc.ErrorDescription ?? "（無し）");
                }

                r.Done();
            }
        }

        /// <summary>FA-6.4 証明書に紐づくトークンは、その証明書の要求でしか使えない</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTargets))]
        public async Task FA0604_証明書に紐づくトークンはその証明書の要求でしか使えない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient2_2);

                TestReport r = this.Report("FA-6.4",
                    "mTLS で得たアクセス トークンは cnf を持ち、その証明書を提示した要求でしか使えない",
                    "**cnf は、トークンを証明書に紐づける**（sender-constrained。RFC 8705 3）。"
                    + "値は**証明書（DER）の SHA-256 を BASE64URL したもの**（同 3.1）。"
                    + "保護されたリソース（ここでは /userinfo）は、**提示された証明書と照合して**、"
                    + "合わなければ受け付けない。紐づいていないトークン（cnf 無し）は、これまでどおり bearer として扱う。",
                    "RFC 8705 §3 / §3.1 / RFC 6750 §3.1");

                r.Target("client_name=" + KnownClients.TestClient2_2 + "（fapi2 登録）");

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                using (X509Certificate2 other = TestCertificate.ForTarget(client.Target, MtlsTests.OtherSubjectDn))
                {
                    r.Step("(1) mTLS でトークンを取り、cnf の値を確かめる");

                    JsonResponse token = await MtlsTests.CodeWithCertificateAsync(client, reg, cert);
                    Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: トークンが返ること");

                    JsonElement claims = Jwt.Payload(token.AccessToken);
                    string thumbprint = "";

                    if (claims.TryGetProperty("cnf", out JsonElement cnf)
                        && cnf.TryGetProperty("x5t#S256", out JsonElement x5t))
                    {
                        thumbprint = x5t.GetString() ?? "";
                    }

                    string expected = Base64Url.Encode(SHA256.HashData(cert.RawData));

                    r.Verify("cnf の x5t#S256 は、証明書の SHA-256（BASE64URL）",
                        thumbprint == expected,
                        "RFC 8705 3.1 の値",
                        string.IsNullOrEmpty(thumbprint) ? "**無し**"
                            : (thumbprint == expected ? "一致" : "**別の値**（長さ " + thumbprint.Length + "）"));

                    r.Step("(2) 同じ証明書を提示して /userinfo を呼ぶ");

                    JsonResponse ok = await client.UserInfoWithCertificateAsync(token.AccessToken, cert);

                    r.VerifyEqual("HTTP 200", "200", ((int)ok.StatusCode).ToString());
                    r.Verify("sub が返る", MtlsTests.HasSub(ok), "sub あり", MtlsTests.HasSub(ok) ? "あり" : "**無し**");

                    r.Step("(3) 証明書を提示せずに /userinfo を呼ぶ");

                    JsonResponse none = await client.UserInfoWithCertificateAsync(token.AccessToken, null);

                    r.VerifyEqual("HTTP 401", "401", ((int)none.StatusCode).ToString());
                    r.VerifyEqual("エラーは invalid_token", "invalid_token", none.Error ?? "（無し）");
                    r.Verify("利用者の属性を返さない", !MtlsTests.HasSub(none),
                        "sub 無し", MtlsTests.HasSub(none) ? "**返してしまった**" : "無し");

                    r.Step("(4) 別の証明書を提示して /userinfo を呼ぶ");

                    JsonResponse mismatch = await client.UserInfoWithCertificateAsync(token.AccessToken, other);

                    r.VerifyEqual("HTTP 401", "401", ((int)mismatch.StatusCode).ToString());
                    r.VerifyEqual("エラーは invalid_token", "invalid_token", mismatch.Error ?? "（無し）");
                }

                r.Done();
            }
        }

        /// <summary>FA-6.5 mTLS で refresh_token を使える（表の「refresh_token × mTLS」の行）</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(MtlsTargets))]
        public async Task FA0605_mTLSでrefresh_tokenを使える(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                MtlsTests.SkipIfNoMtls(client.Target);
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient2_2);

                TestReport r = this.Report("FA-6.5",
                    "client_mode=fapi2 のクライアントは、mTLS で refresh_token を使える",
                    "**`ClientModePolicy` の表で、E2E が無かった唯一の行**（`refresh_token × mTLS`。#245 の段階 1）。"
                    + "#239 の段階 3 で **fapi1 / fapi2 にも refresh_token を開いた**が、"
                    + "**開いたのは `private_key_jwt`（`RT-239.5`）と mTLS の 2 つ**で、"
                    + "**mTLS の側は「発行される」ことだけを `FA-6.1` が見ており、"
                    + "実際に更新できるかは測っていなかった。**"
                    + "**client_secret では開かない**ことも、ここで対照として見る（FAPI は秘密ベースの認証を認めない）。",
                    "RFC 8705 §2.1 / FAPI 2.0 / #239 の段階 3 / #245 の段階 1");

                r.Target("client_name=" + KnownClients.TestClient2_2 + "（fapi2。Subject 一致の証明書）");

                using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, KnownClients.MtlsSubjectDn))
                {
                    r.Step("(1) mTLS の認可コードで、refresh_token を得る");

                    JsonResponse token = await MtlsTests.CodeWithCertificateAsync(client, reg, cert);

                    r.Verify("refresh_token が返る", !string.IsNullOrEmpty(token.RefreshToken),
                        "返る",
                        string.IsNullOrEmpty(token.RefreshToken)
                            ? "**返らない**（" + MtlsTests.Outcome(token) + "）" : "返った（値は伏せる）");

                    Assert.False(string.IsNullOrEmpty(token.RefreshToken), "前提: refresh_token が返ること");

                    r.Step("(2) 同じ証明書を提示して更新する");

                    JsonResponse refreshed = await client.TokenWithCertificateAsync(
                        new Dictionary<string, string>()
                        {
                            { "grant_type", "refresh_token" },
                            { "refresh_token", token.RefreshToken },
                            { "client_id", reg.ClientId }
                        }, cert);

                    r.Verify("新しいアクセス トークンが返る",
                        !string.IsNullOrEmpty(refreshed.AccessToken),
                        "返る", MtlsTests.Outcome(refreshed));

                    Assert.False(string.IsNullOrEmpty(refreshed.AccessToken), "前提: 更新できること");

                    JsonElement claims = Jwt.Payload(refreshed.AccessToken);

                    r.Verify("更新後のトークンにも cnf が載る（証明書に紐づく）",
                        Jwt.Has(claims, "cnf"),
                        "cnf あり", Jwt.Has(claims, "cnf") ? "cnf あり" : "**無し**");

                    // **更新の前後で、トークンの名乗りが変わらないこと**（#245 で直した）。
                    //   以前は `GrantRefreshTokenCredentials` が `ProtectFromPayload` に
                    //   **`ClientMode.normal` を固定で渡していた**ため、
                    //   **更新すると fapi クレームが消えていた**（このテストで実測して直した）。
                    r.VerifyEqual("更新後も fapi クレームは登録どおり fapi2",
                        "fapi2", Jwt.String(claims, "fapi") ?? "（無し）");

                    r.Step("(3)（対照）証明書を提示せずに更新すると通らない");

                    JsonResponse withoutCert = await client.TokenWithCertificateAsync(
                        new Dictionary<string, string>()
                        {
                            { "grant_type", "refresh_token" },
                            { "refresh_token", token.RefreshToken },
                            { "client_id", reg.ClientId }
                        }, null);

                    r.Verify("トークンを返さない", string.IsNullOrEmpty(withoutCert.AccessToken),
                        "返さない", MtlsTests.Outcome(withoutCert));

                    r.VerifyEqual("エラーは invalid_client",
                        "invalid_client", withoutCert.Error ?? "（無し）");

                    r.Note("**fapi2 は client_secret を通さない**ので、"
                        + "証明書が無ければ更新できない（表の `refresh_token × Any → normal` の行には当たらない）。");
                }

                r.Done();
            }
        }
    }
}
