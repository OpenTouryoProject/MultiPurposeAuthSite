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
//* クラス名        ：SelfTestFapi1Tests
//* クラス日本語名  ：RT 自己テストの FAPI1 のボタンを、結果の画面まで通す（#341）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/07  玄人 幸道         新規（#341）
//*  2026/11/07  玄人 幸道         RT-341.2（「FAPI1 PC, PKCE」のボタン）を足した（OpenTouryo#670 の取り込みの後。#341）
//*  2026/11/17  玄人 幸道         FAPI1 のボタンは JARM で要求するので、応答を Unwrap して読む。RT-341.2 に response_mode の確かめを足した（#381）
//*  2026/12/09  玄人 幸道         RT-341.2 は、/ros に預けた Request Object の中の PKCE・response_mode を、URL ではなく、JARM の応答と code_verifier の引き換えで確かめる（#498）
//**********************************************************************************

using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-341. 自己テストの FAPI1 のボタンが、`private_key_jwt` で認可コードを引き換え、結果の画面まで進む。
    /// </summary>
    /// <remarks>
    /// **`RT-324.7`（FAPI1・FAPI1_OIDC）と `RT-245.6`（FAPI1_PKCE）は、`/authorize` へ送るところまで**を見ていた。
    /// 戻り（`/Account/OAuth2AuthorizationCodeGrantClient`）のトークン要求は、
    /// **方法を明示していない `FAPI1_Client` では `invalid_client` になっていた**（#307 の段階 3 から。#341）。
    ///
    /// **「FAPI1 PC, PKCE」は `RT-341.2`。** アサーションと `code_verifier` を一緒に送る口が
    /// Open棟梁 のクライアントに無かったので、足してから測った（OpenTouryo#670）。
    ///
    /// **FAPI1 のボタンは JARM（`response_mode=jwt`）で要求する**（fapi1 の登録は JARM の要求だけを受ける。#381）。
    /// **応答は `response`（JWT）で返る**ので、`Unwrap` で code を読む。**戻りの画面へは、受け取った URL をそのまま渡す**（自己テストの受け口が JARM を検証する）。
    /// </remarks>
    public class SelfTestFapi1Tests : TargetTestBase
    {
        /// <summary>エラー画面の見出し</summary>
        private const string ErrorHeading = "<h2 class=\"text-danger\">";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SelfTestFapi1Tests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-341.1

        /// <summary>RT-341.1 自己テストの FAPI1 のボタンが、private_key_jwt で引き換えて、結果の画面まで進む</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT34101_自己テストのFAPI1のボタンが結果の画面まで進む(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-341.1",
                    "自己テストの FAPI1 のボタン（FAPI1・FAPI1, OIDC）が、private_key_jwt を明示した fapi1 の登録を選び、トークンを得て結果の画面まで進む",
                    "**自己テストは、FAPI1 の認可コードを `private_key_jwt`（`client_assertion`）で引き換える。**"
                    + "**登録が方法を明示していないと、`private_key_jwt` は通らない**（登録が空なら `client_secret` だけ）。"
                    + "**fapi1 の登録は `client_secret` では引き換えられない**ので、**明示した登録を選ぶ必要がある。**",
                    "RFC 7523 §2.2 / RFC 7591 §2 / #341");

                string configured = client.Config.FindClientIdByName(KnownClients.Fapi1PrivateKeyJwtClient);

                Skip.If(string.IsNullOrEmpty(configured),
                    "client_name=" + KnownClients.Fapi1PrivateKeyJwtClient + " が構成ファイルに在りません（雛形から写してください。#341）: "
                    + client.Config.Path);

                await client.SignInAsync();

                r.Target("自己テスト（ClientType=fapi1）: " + KnownClients.Fapi1PrivateKeyJwtClient + "（fapi1。token_endpoint_auth_method=private_key_jwt）");

                foreach (string starter in new string[] { "AuthorizationCodeFAPI1", "AuthorizationCodeFAPI1_OIDC" })
                {
                    r.Step("「" + starter + "」を押し、認可して、戻りの画面を開く");

                    HttpResponseMessage start = await client.StartSelfTestAsync(starter, "fapi1");
                    string authorizeUrl = (start.Headers.Location == null) ? null : start.Headers.Location.OriginalString;

                    Skip.If(string.IsNullOrEmpty(authorizeUrl),
                        "自己テストが認可リクエストへ飛びません（HTTP " + (int)start.StatusCode + "。IsLockedDownTestEndpoints を確認）。");

                    //  **選んだのは、private_key_jwt を明示した登録**（FAPI1_Client ではない）。
                    r.VerifyEqual(starter + " : client_id は " + KnownClients.Fapi1PrivateKeyJwtClient, configured,
                        Saml2.QueryValue(authorizeUrl, "client_id"));

                    AuthZResponse authz = (await client.AuthorizeAndGrantAsync(client.ToLocalUrl(authorizeUrl))).Unwrap();
                    Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが返ること（" + authz.ToString() + "）");

                    HttpResponseMessage screen = await client.GetAsync(authz.Location);
                    string html = await screen.Content.ReadAsStringAsync();

                    r.Verify(starter + " : 結果の画面が返る（エラー画面にならない）",
                        screen.StatusCode == HttpStatusCode.OK && !html.Contains(ErrorHeading),
                        "HTTP 200 / エラー画面ではない", "HTTP " + (int)screen.StatusCode + " / " + Html.Describe(html));

                    string accessToken = Html.FieldValue(html, "AccessToken");

                    r.Verify(starter + " : access_token が出る（トークン要求が通った）", !string.IsNullOrEmpty(accessToken),
                        "出る", string.IsNullOrEmpty(accessToken) ? "**出ない**（" + Html.FieldValue(html, "Response") + "）" : "出る");

                    if (starter.EndsWith("_OIDC"))
                    {
                        string idToken = Html.FieldValue(html, "IdToken");

                        r.Verify(starter + " : id_token が出る", !string.IsNullOrEmpty(idToken),
                            "出る", string.IsNullOrEmpty(idToken) ? "**出ない**" : "出る");
                    }
                }

                r.Done();
            }
        }

        #endregion

        #region RT-341.2

        /// <summary>RT-341.2 自己テストの「FAPI1 PC, PKCE」のボタンが、private_key_jwt と code_verifier で引き換えて、結果の画面まで進む</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT34102_自己テストのFAPI1のPKCEのボタンが結果の画面まで進む(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-341.2",
                    "自己テストの「FAPI1 PC, PKCE」のボタンが、private_key_jwt で認証し code_verifier も送って引き換え、結果の画面まで進む",
                    "**`code_challenge` を付けて認可を求めたコードは、トークン要求で `code_verifier` が要る。**"
                    + "**クライアント認証（`private_key_jwt`）とは別に送る**（PKCE はクライアント認証ではない）。"
                    + "**アサーションだけを送っていた間は、このボタンは通らなかった。**",
                    "RFC 7636 §4.5 / RFC 7523 §2.2 / #341");

                string configured = client.Config.FindClientIdByName(KnownClients.Fapi1PrivateKeyJwtClient);

                Skip.If(string.IsNullOrEmpty(configured),
                    "client_name=" + KnownClients.Fapi1PrivateKeyJwtClient + " が構成ファイルに在りません（雛形から写してください。#341）: "
                    + client.Config.Path);

                await client.SignInAsync();

                r.Target("自己テスト（ClientType=fapi1）: AuthorizationCodeFAPI1_PKCE / " + KnownClients.Fapi1PrivateKeyJwtClient);

                r.Step("(1) 「AuthorizationCodeFAPI1_PKCE」を押す");

                HttpResponseMessage start = await client.StartSelfTestAsync("AuthorizationCodeFAPI1_PKCE", "fapi1");
                string authorizeUrl = (start.Headers.Location == null) ? null : start.Headers.Location.OriginalString;

                Skip.If(string.IsNullOrEmpty(authorizeUrl),
                    "自己テストが認可リクエストへ飛びません（HTTP " + (int)start.StatusCode + "。IsLockedDownTestEndpoints を確認）。");

                r.VerifyEqual("client_id は " + KnownClients.Fapi1PrivateKeyJwtClient, configured,
                    Saml2.QueryValue(authorizeUrl, "client_id"));

                //  **認可要求のパラメタは、/ros に預けた署名した Request Object の中にある**（fapi1 の登録は、署名した Request Object を
                //    伴わない認可要求を断る。FAPI 1.0 Advanced §5.2.2 の 1。#498）。**URL には client_id と request_uri だけが載る**ので、
                //    **code_challenge・code_challenge_method（S256）は URL では見えない。** **S256 の宣言が値と噛み合っていることは、下の (2) で、
                //    code_verifier を送った引き換えが通ることで確かめる**（plain と宣言していれば、challenge == verifier の比較になり通らない。#245）。
                r.Verify("request_uri（/ros に預けた署名した Request Object）で送る",
                    !string.IsNullOrEmpty(Saml2.QueryValue(authorizeUrl, "request_uri")),
                    "request_uri あり", string.IsNullOrEmpty(Saml2.QueryValue(authorizeUrl, "request_uri")) ? "**無い**" : "あり");

                r.Step("(2) 認可して、戻りの画面を開く（トークン要求は private_key_jwt ＋ code_verifier）");

                AuthZResponse raw = await client.AuthorizeAndGrantAsync(client.ToLocalUrl(authorizeUrl));

                //  **fapi1 の登録は JARM の要求だけを受ける**（FAPI 1.0 Advanced §5.2.2 の 2。#381）。**応答が JARM（response に JWT）であることで見る。**
                r.Verify("応答は JARM（response に JWT。Request Object の response_mode=jwt）", !string.IsNullOrEmpty(raw.Get("response")),
                    "response あり", string.IsNullOrEmpty(raw.Get("response")) ? "**無い**（" + raw.ToString() + "）" : "あり");

                AuthZResponse authz = raw.Unwrap();
                Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが返ること（" + authz.ToString() + "）");

                HttpResponseMessage screen = await client.GetAsync(authz.Location);
                string html = await screen.Content.ReadAsStringAsync();

                r.Verify("結果の画面が返る（エラー画面にならない）",
                    screen.StatusCode == HttpStatusCode.OK && !html.Contains(ErrorHeading),
                    "HTTP 200 / エラー画面ではない", "HTTP " + (int)screen.StatusCode + " / " + Html.Describe(html));

                string accessToken = Html.FieldValue(html, "AccessToken");

                r.Verify("access_token が出る（トークン要求が通った）", !string.IsNullOrEmpty(accessToken),
                    "出る", string.IsNullOrEmpty(accessToken) ? "**出ない**（" + Html.FieldValue(html, "Response") + "）" : "出る");

                string idToken = Html.FieldValue(html, "IdToken");

                r.Verify("id_token が出る", !string.IsNullOrEmpty(idToken),
                    "出る", string.IsNullOrEmpty(idToken) ? "**出ない**" : "出る");

                r.Done();
            }
        }

        #endregion
    }
}
