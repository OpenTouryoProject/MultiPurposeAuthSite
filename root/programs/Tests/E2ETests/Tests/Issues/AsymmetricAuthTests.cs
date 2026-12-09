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
//* クラス名        ：AsymmetricAuthTests
//* クラス日本語名  ：RT-239 認可コード以外でも private_key_jwt で認証する（#239）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/26  玄人 幸道         新規（#239 の段階 1・2）
//*  2026/09/29  玄人 幸道         更新後も fapi クレームが載ることを確認（#245）
//*  2026/09/30  玄人 幸道         RT-129.1（ES256 の client_assertion）を追加（#129 の段階 2）
//*  2026/10/03  玄人 幸道         RT-262.1（登録で絞ったalg以外は通らない）を追加（#262）
//*  2026/10/19  玄人 幸道         方法を明示したTestClient_24に向けた（#307 の段階 3）
//*  2026/11/01  玄人 幸道         fapi2 の登録の client_assertion は、aud を issuer にした（#323）
//*  2026/11/04  玄人 幸道         クライアント名を改めた（TestClient1〜4・6。TestClient5 は種データの TestClient_36 へ移した）
//*  2026/11/08  玄人 幸道         RT-239.5 : 自己テストの FAPI2 のボタンが PKCE を使うので、code_verifier も送る（#345）
//*  2026/11/10  玄人 幸道         WithClientAssertion を internal にした（RT-352 で使う。#352）
//*  2026/11/15  玄人 幸道         fapi2 の client_assertion を PS256 で署名し、RT-129.1 の広告に PS256 を足した（#395）
//*  2026/11/17  玄人 幸道         client_assertion の aud を issuer にした（クライアント認証は issuer だけを受ける。RFC 10070 §4。#398）
//*  2026/11/24  玄人 幸道         RT-239.5 は、fapi2 の登録でトークンを取るときに DPoP の証明を添える（fapi2 は送信者の拘束が必須になった。#429）
//*  2026/12/09  玄人 幸道         RT-239.3 の観点とクラスのコメントの RFC 7662 §2.1 の引き方を直した（「何らかの認可」を求めるだけ。#505）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-239. `private_key_jwt` を、認可コード グラント以外でも受ける。
    /// </summary>
    /// <remarks>
    /// #238 で `client_assertion` を読むようにしたが、**受ける場所が限られていた。**
    /// `refresh_token` / ROPC / `client_credentials` の各グラントは**引数にアサーションを持たず**、
    /// `/revoke` と `/introspect` は **`client_assertion` を読んでさえいなかった。**
    ///
    /// 仕様は「**トークン エンドポイントと同じクライアント認証**」を求めている（RFC 6749 §6 / RFC 7009 §2.1）。
    /// 照会は、RFC 7662 §2.1 が「何らかの認可」を求めるだけで、**MPAS が同じクライアント認証にしている**（#239。#505）。
    /// **FAPI 2.0 は、その方式を MTLS と `private_key_jwt` に限っている。**
    ///
    /// **主に測るのは `TestClient`（normal）。** 秘密と RSA 公開鍵の両方を登録しているので、
    /// 「秘密を持つクライアントが、あえて非対称で認証する」形を確かめられる。
    ///
    /// **段階 3 で、`refresh_token` を `fapi1` / `fapi2` にも開いた**
    /// （証明は `private_key_jwt` / mTLS に限る。`client_secret` では開かない）。
    /// それまでは `ClientModePolicy` が認可コード以外を normal に限っており、
    /// **fapi2 は refresh_token を受け取れなかった**（発行もされなかった）。`RT-239.5`
    /// </remarks>
    public class AsymmetricAuthTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AsymmetricAuthTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>client_assertion（RS256）を作る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <returns>JWS</returns>
        /// <remarks>`aud` は issuer（RFC 10070 §4。#398）。</remarks>
        private static string CreateClientAssertion(IdPClient client, string clientId)
        {
            return AsymmetricAuthTests.CreateClientAssertion(client, clientId, false);
        }

        /// <summary>client_assertion を作る（#129 の段階 2 で ES256 を足した）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="es256">true なら ES256、false なら RS256（`aud` を渡したときは PS256）</param>
        /// <param name="aud">aud（null なら issuer。RFC 10070 §4。#398）</param>
        /// <returns>JWS</returns>
        /// <remarks>
        /// **署名鍵は、クライアント登録の公開鍵と対になる構成ファイルの鍵。**
        /// RS256 は `jwk_rsa_publickey` ↔ `SpRp_RsaPfxFilePath`、
        /// ES256 は `jwk_ecdsa_publickey` ↔ `SpRp_EcdsaPfxFilePath`。
        ///
        /// **`aud` を渡すのは fapi2 の登録のときだけ**（`WithClientAssertion` の呼び出し）。**そのときは PS256 で署名する**
        /// （#395。FAPI の登録は RS256 の client_assertion を断る。FAPI 1.0 Advanced §8.6）。PS256 の鍵は RS256 と同じ RSA の鍵。
        /// </remarks>
        private static string CreateClientAssertion(IdPClient client, string clientId, bool es256, string aud = null)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Dictionary<string, object> payload = new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", aud ?? client.Issuer() },
                { "jti", Guid.NewGuid().ToString("N") },
                { "iat", now },
                { "exp", now + 300 }
            };

            if (es256)
            {
                return JwsSigner.SignES256(client, payload);
            }

            return (aud == null)
                ? JwsSigner.SignRS256(client, payload) : JwsSigner.SignPS256(client, payload);
        }

        /// <summary>認可コードを取り、client_assertion で交換する（#307 の段階 3）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="scope">スコープ</param>
        /// <returns>トークン応答</returns>
        /// <remarks>
        /// **client_secret を一度も使わない。**
        ///
        /// **段階 3 で、登録された `token_endpoint_auth_method` を認証で効かせる**ように
        /// なったので、**`private_key_jwt` のクライアントは、交換も client_assertion で行う。**
        /// **以前は「交換は秘密、更新はアサーション」と混ぜていた**が、
        /// **仕様（RFC 7591 §2）の `token_endpoint_auth_method` は 1 つ**であり、
        /// **混ぜられたのは、この実装が方法を見ていなかったから**である。
        /// </remarks>
        private static async Task<JsonResponse> TokenByClientAssertionAsync(
            IdPClient client, ClientRegistration reg, string scope)
        {
            AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                client, reg, scope, redirectUri: reg.RedirectUri);

            Assert.False(string.IsNullOrEmpty(authz.Code), "前提: code が発行されること");

            return await client.TokenAsync(
                AsymmetricAuthTests.WithClientAssertion(client, reg.ClientId,
                    new Dictionary<string, string>()
                    {
                        { "grant_type", "authorization_code" },
                        { "code", authz.Code },
                        { "redirect_uri", reg.RedirectUri }
                    }));
        }

        /// <summary>client_assertion だけを添えたフォームを作る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="items">フォームの中身</param>
        /// <param name="aud">aud（null なら issuer。RFC 10070 §4。#398）</param>
        /// <returns>フォーム</returns>
        internal static Dictionary<string, string> WithClientAssertion(
            IdPClient client, string clientId, IDictionary<string, string> items, string aud = null)
        {
            Dictionary<string, string> form = new Dictionary<string, string>(items)
            {
                { "client_assertion", AsymmetricAuthTests.CreateClientAssertion(client, clientId, false, aud) },
                { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
            };

            return form;
        }

        /// <summary>RT-239.1 refresh_token を private_key_jwt で更新できる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT23901_refresh_tokenをprivate_key_jwtで更新できる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(
                    client, KnownClients.TestClient_24);

                TestReport r = this.Report("RT-239.1",
                    "refresh_token の更新を、private_key_jwt のクライアント認証で行える",
                    "**RFC 6749 §6 は、コンフィデンシャル クライアントの認証を求めている**が、"
                    + "方式は限定していない。**FAPI 2.0 は MTLS と private_key_jwt に限る**ので、"
                    + "ここが通らないと、**アクセス トークンが切れるたびに認可からやり直す**ことになる。"
                    + "`GrantRefreshTokenCredentials` は**引数にアサーションを持っていなかった**（#239）。",
                    "RFC 6749 §6 / RFC 7523 §2.2 / FAPI 2.0 / #239");

                r.Target("client_name=" + KnownClients.TestClient_24
                    + "（normal。token_endpoint_auth_method=private_key_jwt）");

                r.Step("(1) 認可コード フローで refresh_token を得る（交換も client_assertion）");

                JsonResponse token = await AsymmetricAuthTests.TokenByClientAssertionAsync(
                    client, reg, "openid email offline_access");

                string refreshToken = token.String("refresh_token");

                Skip.If(string.IsNullOrEmpty(refreshToken),
                    "refresh_token が返らない（offline_access の扱い。EX-1 を見ること）。");

                r.Step("(2) client_secret を送らず、client_assertion で更新する");

                JsonResponse refreshed = await client.TokenAsync(
                    AsymmetricAuthTests.WithClientAssertion(client, reg.ClientId,
                        new Dictionary<string, string>()
                        {
                            { "grant_type", "refresh_token" },
                            { "refresh_token", refreshToken }
                        }));

                r.VerifyEqual("HTTP 200", "200", ((int)refreshed.StatusCode).ToString());

                r.Verify("access_token が返る", !string.IsNullOrEmpty(refreshed.AccessToken),
                    "access_token あり",
                    string.IsNullOrEmpty(refreshed.AccessToken) ? refreshed.ToString() : "あり（値は伏せる）");

                r.Note("**client_id も送っていない。** アサーションの `iss` から引く（RFC 7523 §3）。"
                    + "refresh_token と発行先の結び付け（#188）も、その client_id で確かめられる。");

                r.Done();
            }
        }

        /// <summary>RT-239.2 /revoke を private_key_jwt で呼べる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT23902_revokeをprivate_key_jwtで呼べる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(
                    client, KnownClients.TestClient_24);

                TestReport r = this.Report("RT-239.2",
                    "トークンの失効（/revoke）を、private_key_jwt のクライアント認証で行える",
                    "**RFC 7009 §2.1 は「RFC 6749 §2.3 の資格情報を含める」としている**"
                    + "（＝トークン エンドポイントと同じ方式）。"
                    + "以前は `client_assertion` を読んでおらず、**秘密を持たないクライアントは失効できなかった。**"
                    + "失効できないと、**漏れたトークンを止める手段が無い。**",
                    "RFC 7009 §2.1 / RFC 7523 §2.2 / #239");

                r.Target("client_name=" + KnownClients.TestClient_24
                    + "（token_endpoint_auth_method=private_key_jwt）");

                r.Step("(1) トークンを得る（交換も client_assertion）");

                JsonResponse token = await AsymmetricAuthTests.TokenByClientAssertionAsync(
                    client, reg, "openid email");

                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: access_token が返ること");

                r.Step("(2) client_assertion で POST /revoke");

                JsonResponse revoked = await client.PostJsonAsync("/revoke",
                    AsymmetricAuthTests.WithClientAssertion(client, reg.ClientId,
                        new Dictionary<string, string>()
                        {
                            { "token", token.AccessToken },
                            { "token_type_hint", "access_token" }
                        }));

                r.VerifyEqual("HTTP 200（RFC 7009 §2.2）", "200", ((int)revoked.StatusCode).ToString());

                r.Step("(3) 失効したことを確かめる（/userinfo が 401）");

                JsonResponse userInfo = await client.UserInfoAsync(token.AccessToken);

                r.VerifyEqual("失効後は 401", "401", ((int)userInfo.StatusCode).ToString());

                r.Done();
            }
        }

        /// <summary>RT-239.3 /introspect を private_key_jwt で呼べる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT23903_introspectをprivate_key_jwtで呼べる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(
                    client, KnownClients.TestClient_24);

                TestReport r = this.Report("RT-239.3",
                    "トークンの問い合わせ（/introspect）を、private_key_jwt のクライアント認証で行える",
                    "**RFC 7662 §2.1 は、この口に何らかの認可を求めている**（方法は決めていない。MPAS はトークン エンドポイントと同じクライアント認証にしている。#505）。"
                    + "以前は `client_assertion` を読んでおらず、**秘密を持たないクライアントは問い合わせできなかった。**",
                    "RFC 7662 §2.1 / RFC 7523 §2.2 / #239");

                r.Target("client_name=" + KnownClients.TestClient_24
                    + "（token_endpoint_auth_method=private_key_jwt）");

                r.Step("(1) トークンを得る（交換も client_assertion）");

                JsonResponse token = await AsymmetricAuthTests.TokenByClientAssertionAsync(
                    client, reg, "openid email");

                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: access_token が返ること");

                r.Step("(2) client_assertion で POST /introspect");

                JsonResponse res = await client.PostJsonAsync("/introspect",
                    AsymmetricAuthTests.WithClientAssertion(client, reg.ClientId,
                        new Dictionary<string, string>()
                        {
                            { "token", token.AccessToken },
                            { "token_type_hint", "access_token" }
                        }));

                r.VerifyEqual("HTTP 200", "200", ((int)res.StatusCode).ToString());

                bool active = res.IsJson
                    && res.Json.TryGetProperty("active", out System.Text.Json.JsonElement value)
                    && value.ValueKind == System.Text.Json.JsonValueKind.True;

                r.Verify("active が true", active, "true", active ? "true" : "**true でない**");

                r.Done();
            }
        }

        /// <summary>RT-239.5 fapi2 も private_key_jwt で refresh_token を使える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT23905_fapi2もrefresh_tokenを使える(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.Fapi2Client);

                TestReport r = this.Report("RT-239.5",
                    "fapi2 の登録でも、非対称の証明なら refresh_token を使える",
                    "**FAPI 1.0 Advanced も FAPI 2.0 も refresh token を禁じていない。**"
                    + "以前は ClientModePolicy が認可コード以外を normal に限っていたため、"
                    + "**fapi1 / fapi2 は refresh_token を受け取れなかった**"
                    + "（MayUse が false なので発行もされない）。"
                    + "**client_secret では開かない**（FAPI は秘密ベースの認証を認めない）。",
                    "FAPI 2.0 / RFC 6749 §6 / #239 の段階 3");

                r.Target("client_name=" + KnownClients.Fapi2Client + "（fapi2。JAR で認可し、private_key_jwt で交換）");

                r.Step("(1) FAPI2 の自己テストで code を得て、client_assertion で交換する");

                System.Net.Http.HttpResponseMessage starter = await client.StartSelfTestAsync(
                    "AuthorizationCodeFAPI2", "fapi2");

                string location = (starter.Headers.Location == null)
                    ? null : starter.Headers.Location.OriginalString;

                Skip.If(string.IsNullOrEmpty(location),
                    "FAPI2 の自己テストが動かない（起動 URL の食い違い。RT-197.1 を見ること）。");

                //  **自己テストの FAPI2 のボタンは PKCE（S256）を使う**（#345）。
                //    code_challenge は Request Object に入っているので、**code_verifier も送る**（RFC 7636 §4.6）。
                string codeVerifier = client.SelfTestCodeVerifier();

                Assert.False(string.IsNullOrEmpty(codeVerifier), "前提: 自己テストが code_verifier を Cookie に置くこと（#345）");

                AuthZResponse authz = await client.AuthorizeAndGrantAsync(client.ToLocalUrl(location));

                Assert.False(string.IsNullOrEmpty(authz.Code), "前提: code が発行されること");

                JsonResponse token = await client.TokenWithDPoPAsync(
                    AsymmetricAuthTests.WithClientAssertion(client, reg.ClientId,
                        new Dictionary<string, string>()
                        {
                            { "grant_type", "authorization_code" },
                            { "code", authz.Code },
                            { "redirect_uri", reg.RedirectUri },
                            { "code_verifier", codeVerifier }
                        }, await client.IssuerAsync()));

                string refreshToken = token.String("refresh_token");

                r.Verify("fapi2 にも refresh_token が発行される", !string.IsNullOrEmpty(refreshToken),
                    "refresh_token あり",
                    string.IsNullOrEmpty(refreshToken) ? "**発行されない**（" + token.ToString() + "）" : "あり（値は伏せる）");

                Assert.False(string.IsNullOrEmpty(refreshToken), "前提: refresh_token が返ること");

                r.Step("(2) client_assertion で refresh_token を更新する");

                JsonResponse refreshed = await client.TokenWithDPoPAsync(
                    AsymmetricAuthTests.WithClientAssertion(client, reg.ClientId,
                        new Dictionary<string, string>()
                        {
                            { "grant_type", "refresh_token" },
                            { "refresh_token", refreshToken }
                        }, await client.IssuerAsync()));

                r.VerifyEqual("HTTP 200", "200", ((int)refreshed.StatusCode).ToString());

                r.Verify("access_token が返る", !string.IsNullOrEmpty(refreshed.AccessToken),
                    "access_token あり",
                    string.IsNullOrEmpty(refreshed.AccessToken) ? refreshed.ToString() : "あり（値は伏せる）");

                Assert.False(string.IsNullOrEmpty(refreshed.AccessToken), "前提: 更新できること");

                // **更新の前後で、トークンの名乗りが変わらないこと**（#245 で直した）。
                //   以前は `ProtectFromPayload` に `ClientMode.normal` を固定で渡しており、
                //   **更新すると fapi クレームが消えていた**（`FA-6.5` で実測して直した）。
                r.VerifyEqual("更新後も fapi クレームは登録どおり fapi2",
                    "fapi2", Jwt.String(Jwt.Payload(refreshed.AccessToken), "fapi") ?? "（無し）");

                r.Note("**client_secret では通らない**（fapi2 は秘密を持たず、表も開いていない）。"
                    + "mTLS でも通る（同じ行に Mtls を置いた）。");

                r.Done();
            }
        }

        /// <summary>RT-239.4 誤ったアサーションは断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT23904_誤ったアサーションは断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(
                    client, KnownClients.TestClient_24);

                TestReport r = this.Report("RT-239.4",
                    "署名が壊れた client_assertion では、/revoke も /introspect も通らない",
                    "**受け口を増やしたら、そこが緩んでいないことも確かめる。**"
                    + "アサーションは署名だけがクライアントの証明なので、"
                    + "**検証せずに通すと、誰でも他人のトークンを失効できる。**",
                    "RFC 7009 §2.1 / RFC 7662 §2.1 / #239");

                r.Target("client_name=" + KnownClients.TestClient_24
                    + "（private_key_jwt。署名の先頭 1 文字を書き換える）");

                r.Step("(1) 署名を壊した client_assertion を作る");

                string jws = AsymmetricAuthTests.CreateClientAssertion(client, reg.ClientId);
                string[] parts = jws.Split('.');

                // **先頭の 1 文字を変える**（末尾は余りビットで、変えても同じ署名になり得る。RT-233.3 参照）
                parts[2] = (parts[2].StartsWith("A") ? "B" : "A") + parts[2].Substring(1);

                Dictionary<string, string> broken = new Dictionary<string, string>()
                {
                    { "token", "dummy-token" },
                    { "client_assertion", string.Join(".", parts) },
                    { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
                };

                r.Step("(2) POST /revoke");

                JsonResponse revoked = await client.PostJsonAsync("/revoke", broken);

                r.VerifyEqual("/revoke : HTTP 401", "401", ((int)revoked.StatusCode).ToString());

                r.VerifyEqual("/revoke : エラーは invalid_client",
                    "invalid_client", revoked.Error ?? "（無し）");

                r.Step("(3) POST /introspect");

                JsonResponse introspected = await client.PostJsonAsync("/introspect", broken);

                r.VerifyEqual("/introspect : HTTP 401", "401", ((int)introspected.StatusCode).ToString());

                r.VerifyEqual("/introspect : エラーは invalid_client",
                    "invalid_client", introspected.Error ?? "（無し）");

                r.Done();
            }
        }
        /// <summary>RT-129.1 ES256 の client_assertion でもクライアント認証が通る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT12901_ES256のclient_assertionでも認証できる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                // **normal の登録を使う**（`client_credentials` は normal だけが使える。
                //   ClientModePolicy の表）。**写す元の TestClient が RSA と ECDSA の
                //   両方の公開鍵を持つ**ので、**写した TestClient_24 も両方を持つ。**
                //   **方法を明示したクライアントを使う**（#307 の段階 3。
                //   **`TestClient` は秘密で認証するので、鍵では通らない**）。
                ClientRegistration reg = Flows.InjectedRegistration(
                    client, KnownClients.TestClient_24);

                TestReport r = this.Report("RT-129.1",
                    "ES256 で署名した client_assertion でも、クライアント認証が通る",
                    "**以前は RS256 しか通らなかった。**"
                    + "`CmnEndpoints.ClientAuthentication` が **`jwk_rsa_publickey` しか渡していなかった**ため"
                    + "（框の `JwtAssertion.Verify` は **JWK の `kty` を見て RSA / EC を選ぶ**ので、"
                    + "**ECDSA の公開鍵を渡せば ES256 が通る**）。"
                    + "**登録された RSA / ECDSA の鍵を順に試す**ようにした（#129 の段階 2）。"
                    + "**いまは、ヘッダの alg を受けてよいと決めてから、その alg に合う種類の鍵だけを使う**（#395。C-8 と同じ轍を踏まない）。",
                    "RFC 7523 §2.2 / OIDC Core §9（private_key_jwt）/ #129 の段階 2");

                r.Target("client_name=" + KnownClients.TestClient_24
                    + "（normal。private_key_jwt。RSA と ECDSA の両方の公開鍵を登録済み）");

                r.Step("(1) ES256 の client_assertion で client_credentials を要求する");

                JsonResponse es256 = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "client_credentials" },
                    { "scope", "profile" },
                    { "client_assertion", AsymmetricAuthTests.CreateClientAssertion(client, reg.ClientId, true) },
                    { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
                });

                r.Verify("トークンが返る", !string.IsNullOrEmpty(es256.AccessToken),
                    "返る",
                    string.IsNullOrEmpty(es256.AccessToken)
                        ? "**返らない**（" + es256.ToString() + "）" : "返った");

                r.Step("(2)（対照）RS256 でも従来どおり通る");

                JsonResponse rs256 = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "client_credentials" },
                    { "scope", "profile" },
                    { "client_assertion", AsymmetricAuthTests.CreateClientAssertion(client, reg.ClientId, false) },
                    { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
                });

                r.Verify("トークンが返る", !string.IsNullOrEmpty(rs256.AccessToken),
                    "返る",
                    string.IsNullOrEmpty(rs256.AccessToken)
                        ? "**返らない**（" + rs256.ToString() + "）" : "返った");

                r.Step("(3) Discovery が ES256 を広告している");

                JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");

                // **ToString() はキーだけの要約なので使えない**（値が入らない）。
                //   JsonElement.ToString() は整形された JSON になるので、**要素を並べて比べる**。
                List<string> algList = new List<string>();

                foreach (JsonElement one in discovery.Json
                    .GetProperty("token_endpoint_auth_signing_alg_values_supported").EnumerateArray())
                {
                    algList.Add(one.GetString());
                }

                r.VerifyEqual("token_endpoint_auth_signing_alg_values_supported",
                    "RS256, PS256, ES256", string.Join(", ", algList));

                r.Note("**広告と実装を揃えた**（#129 の段階 0 で作った対照表の 1 行目）。"
                    + "**`PS256` は #395 で足した**（検証鍵 `JWS` を受ける `JwtAssertion.Verify`。OpenTouryo#664）。");

                r.Done();
            }
        }

        /// <summary>RT-262.1 登録で絞った alg 以外の client_assertion は通らない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT26201_登録で絞ったalg以外のアサーションは通らない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                // **TestClient_25 は構成ファイルに無い**（種データ。#264）。
                //   写す元（TestClient）は **RSA と ECDSA の公開鍵を両方登録している。**
                //
                //   **以前は RT-129.3 と同じ TestClient_8 を使っていた**（#262）。
                //   あちらは `id_token_signed_response_alg`（発行する側）、
                //   こちらは `token_endpoint_auth_signing_alg`（受ける側）で**別の項目**だが、
                //   **#307 の段階 3 で「1 クライアントは 1 方法」になった**ため、
                //   **あちらは `client_secret`、こちらは `private_key_jwt`** で分けた。
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_25);

                TestReport r = this.Report("RT-262.1",
                    "token_endpoint_auth_signing_alg を登録すると、その alg 以外の client_assertion は通らない",
                    "**いまは「サーバが受ける集合」だけがあり、"
                    + "「このクライアントはこの alg で来る」という宣言が無かった**（#262）。"
                    + "**鍵を両方登録したクライアントは、RS256 でも ES256 でも認証が通る。**"
                    + "**登録で片方に絞れる**ようにした（OIDC Registration 1.0 §2）。"
                    + "**書かなければ、従来どおり両方が通る**（`RT-129.1`）。",
                    "OIDC Registration 1.0 §2 / FAPI 1.0 Advanced §8.6 / #262");

                r.Target("client_name=" + KnownClients.TestClient_25
                    + "（token_endpoint_auth_signing_alg=RS256 / private_key_jwt。"
                    + "鍵は RSA / ECDSA の両方を登録済み）");

                r.Step("(1) 登録した alg（RS256）の client_assertion は通る");

                JsonResponse rs256 = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "client_credentials" },
                    { "scope", "profile" },
                    { "client_assertion", AsymmetricAuthTests.CreateClientAssertion(client, reg.ClientId, false) },
                    { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
                });

                r.Verify("トークンが返る", !string.IsNullOrEmpty(rs256.AccessToken),
                    "返る",
                    string.IsNullOrEmpty(rs256.AccessToken)
                        ? "**返らない**（" + rs256.ToString() + "）" : "返った");

                r.Step("(2) 絞った alg と違う ES256 の client_assertion は通らない");

                JsonResponse es256 = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "client_credentials" },
                    { "scope", "profile" },
                    { "client_assertion", AsymmetricAuthTests.CreateClientAssertion(client, reg.ClientId, true) },
                    { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
                });

                r.Verify("トークンが返らない", string.IsNullOrEmpty(es256.AccessToken),
                    "返らない",
                    string.IsNullOrEmpty(es256.AccessToken)
                        ? "返らなかった（" + es256.ToString() + "）" : "**返してしまった**");

                r.Step("(3)（対照）alg を絞っていないクライアントは、ES256 でも通る");

                //  **方法を明示したクライアントで測る**（#307 の段階 3）。
                //    **`TestClient` は秘密で認証する**ので、**鍵では通らなくなった。**
                //    **`alg` を絞っていない**ことだけが、ここの対照である。
                ClientRegistration plain = Flows.InjectedRegistration(
                    client, KnownClients.TestClient_24);

                JsonResponse notNarrowed = await client.TokenAsync(new Dictionary<string, string>()
                {
                    { "grant_type", "client_credentials" },
                    { "scope", "profile" },
                    { "client_assertion", AsymmetricAuthTests.CreateClientAssertion(client, plain.ClientId, true) },
                    { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
                });

                r.Verify("トークンが返る（登録を書かなければ従来どおり）",
                    !string.IsNullOrEmpty(notNarrowed.AccessToken),
                    "返る",
                    string.IsNullOrEmpty(notNarrowed.AccessToken)
                        ? "**返らない**（" + notNarrowed.ToString() + "）" : "返った");

                r.Note("**絞るのは「受ける側」だけ**である。"
                    + "**発行する側（`id_token_signed_response_alg`）は #129 の段階 2 で入っており、別の項目。**");

                r.Note("**`token_endpoint_auth_signing_alg` と `token_endpoint_auth_method` は別物。**"
                    + "**方法（#307 の段階 3）は「何で認証するか」**、"
                    + "**alg（#262）は「`private_key_jwt` のとき、どの署名を受けるか」**である。"
                    + "**どちらの対照も `private_key_jwt` のクライアントで測る。**");

                r.Note("**`request_object_signing_alg` も同じ形で足した**（#262）。"
                    + "**ただし、受ける集合が `RS256` だけ**なので"
                    + "（上流の `RequestObject.Verify` が RS256 固定）、"
                    + "**いまは書ける値が 1 つしか無く、絞っても結果が変わらない。**"
                    + "**受ける alg を増やすのは「広げる側」の話**で、#262 では扱っていない。");

                r.Done();
            }
        }

    }
}
