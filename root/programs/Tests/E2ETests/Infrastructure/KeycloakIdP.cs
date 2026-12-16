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
//* クラス名        ：KeycloakIdP
//* クラス日本語名  ：相互運用の相手の Keycloak（container/E2E の keycloak。#470）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/08  玄人 幸道         新規（#470）
//*  2026/12/12  玄人 幸道         上流の登録（RegisterAsUpstreamAsync。KeycloakInteropTests から移した）、HttpClient での SAML2 のサインイン（SamlResponseAsync）、レルムを使うテストのコレクションを足した（#485）
//*  2026/12/15  玄人 幸道         レルムの利用者を足して消す管理の API（CreateUserAsync・DeleteUserAsync）と、HttpClient での ID 連携の一巡（FederateAsync）を足した（#562）
//*  2026/12/15  玄人 幸道         ID 連携の一巡（FederateAsync）に、連携を始める画面の ReturnUrl を渡せるようにした（#563）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Tests.Container;

using Xunit;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Infrastructure</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// 相互運用の相手の Keycloak（`container/E2E` の `keycloak`。#470）。
    /// </summary>
    /// <remarks>
    /// **テストに URL・秘密を書かない**（`14_TESTING.md` 9 節）。
    ///
    /// | 値 | 読む先 |
    /// |---|---|
    /// | Keycloak の URL | 稼働中のコンテナの環境変数 `KC_HOSTNAME`（docker inspect） |
    /// | 管理者のパスワード | 同 `KC_BOOTSTRAP_ADMIN_PASSWORD` |
    /// | 利用者・クライアントの秘密 | 取り込むレルムの JSON（`container/E2E/keycloak/mpas-realm.json`） |
    ///
    /// **起動していなければ Skip する**（ID 連携のコンテナと同じ扱い）。
    /// </remarks>
    public static class KeycloakIdP
    {
        /// <summary>compose のサービス名</summary>
        public const string Service = "keycloak";

        /// <summary>レルム</summary>
        public const string Realm = "mpas";

        /// <summary>MPAS（下流）を登録した OIDC のクライアント</summary>
        public const string OidcClientId = "mpas-e2e-oidc";

        /// <summary>MPAS（下流）の上流の登録に書く、SAML2 の client_id</summary>
        /// <param name="targetKey">下流のキー（core / netfx / core_xs / netfx_xs）</param>
        /// <returns>client_id</returns>
        /// <remarks>
        /// **MPAS の SP の entityID（要求の Issuer）は `http://` ＋ この値**（`IdFederationSaml2Request.IssuerOf`。#389）。
        /// **Keycloak のクライアントは、その entityID（`http://mpas-e2e-saml-<キー>`）で登録してある**（mpas-realm.json）。
        /// **下流ごとに分ける** — **MPAS は AuthnRequest に ACS の URL を入れない**（IdP の側の登録に任せる）ので、
        /// **Keycloak のクライアントごとに 1 つの ACS を登録する**（上流のコンテナの MPAS が、ホストの下流ごとにクライアントを分けているのと同じ）。
        /// </remarks>
        public static string SamlClientId(string targetKey)
        {
            return "mpas-e2e-saml-" + targetKey;
        }

        /// <summary>Keycloak を下流にしたときの RP</summary>
        public const string RpClientId = "e2e-rp";

        /// <summary>RP の redirect_uri（名前解決しない。ブラウザの経路で止める）</summary>
        public const string RpRedirectUri = "https://rp.e2e.example/cb";

        /// <summary>上流の MPAS（OIDC）の、Keycloak の IdP の別名</summary>
        public const string OidcAlias = "mpas-oidc";

        /// <summary>上流の MPAS（SAML2）の、Keycloak の IdP の別名</summary>
        public const string SamlAlias = "mpas-saml";

        /// <summary>レルムを使うテストのコレクション（#485）</summary>
        /// <remarks>
        /// **`RT-470.3` は、レルムの署名の鍵を入れ替える**（入れ替えている間は、新しい鍵で署名する）。
        /// **Keycloak の応答を署名の鍵で署名し直すテスト（`RT-485.*`）が、同時に走らないようにする。**
        /// </remarks>
        public const string RealmCollection = "Keycloak のレルムを使うテスト";

        /// <summary>レルムの SAML2 の署名の鍵（`components` の `e2e-client-key`。テストが署名し直すときに使う。#485）</summary>
        public const string SamlSigningPfxFileName = "SHA256RSA_Client.pfx";

        /// <summary>読んだ値（起動していなければ、理由）</summary>
        private static readonly Lazy<State> _state = new Lazy<State>(KeycloakIdP.Load);

        /// <summary>Keycloak の URL（scheme://host:port）</summary>
        public static string Origin
        {
            get { return KeycloakIdP.Require().Origin; }
        }

        /// <summary>レルムの issuer</summary>
        public static string Issuer
        {
            get { return KeycloakIdP.Origin + "/realms/" + KeycloakIdP.Realm; }
        }

        /// <summary>レルムの利用者名</summary>
        public static string UserName
        {
            get { return KeycloakIdP.Require().UserName; }
        }

        /// <summary>レルムの利用者のパスワード</summary>
        public static string UserPassword
        {
            get { return KeycloakIdP.Require().UserPassword; }
        }

        /// <summary>レルムの利用者のメアド</summary>
        public static string UserEmail
        {
            get { return KeycloakIdP.Require().UserEmail; }
        }

        /// <summary>クライアントの秘密（レルムの JSON）</summary>
        /// <param name="clientId">client_id</param>
        /// <returns>秘密</returns>
        public static string ClientSecret(string clientId)
        {
            string secret;

            return KeycloakIdP.Require().Secrets.TryGetValue(clientId, out secret) ? secret : null;
        }

        /// <summary>起動していなければ Skip する</summary>
        /// <returns>Keycloak の URL</returns>
        public static async Task<string> SkipIfDownAsync()
        {
            State s = KeycloakIdP.Require();
            bool up = false;

            using (HttpClient http = KeycloakIdP.NewHttp())
            {
                try
                {
                    HttpResponseMessage res = await http.GetAsync(
                        KeycloakIdP.Issuer + "/.well-known/openid-configuration");

                    up = res.IsSuccessStatusCode;
                }
                catch (HttpRequestException)
                {
                    up = false;
                }
                catch (TaskCanceledException)
                {
                    up = false;
                }
            }

            Skip.IfNot(up,
                "Keycloak（" + s.Origin + "）が応答しません。起動の直後なら、レルムの取り込みが済むまで待ってください"
                + "（container\\E2E\\2_DockerComposeUp.bat。#470）。");

            return s.Origin;
        }

        /// <summary>下流の管理画面で、Keycloak を上流に足す（前の実行の残りは消してから。#470）</summary>
        /// <param name="admin">IdPClient（下流）</param>
        /// <param name="upstreamKey">上流の鍵（管理画面の行）</param>
        /// <param name="protocol">oidc / saml2</param>
        /// <returns>Task</returns>
        /// <remarks>**終わったら `IdFederationAdmin.DeleteAsync` で消す**（構成ファイルを変えない）。</remarks>
        public static async Task RegisterAsUpstreamAsync(IdPClient admin, string upstreamKey, string protocol)
        {
            await admin.SignInAsAdministratorAsync();

            string index = await IdFederationAdmin.SkipIfLockedDownAsync(admin);

            if (IdFederationAdmin.Contains(index, upstreamKey))
            {
                await IdFederationAdmin.DeleteAsync(admin, upstreamKey);
            }

            string issuer = KeycloakIdP.Issuer;
            Dictionary<string, string> extra;

            if (protocol == "oidc")
            {
                extra = new Dictionary<string, string>()
                {
                    { "ClientID", KeycloakIdP.OidcClientId },
                    { "ClientSecret", KeycloakIdP.ClientSecret(KeycloakIdP.OidcClientId) },
                    { "DiscoveryUrl", issuer + "/.well-known/openid-configuration" },
                    { "JwkSetUri", issuer + "/protocol/openid-connect/certs" },
                    { "AuthorizeEndpoint", issuer + "/protocol/openid-connect/auth" },
                    { "TokenEndpoint", issuer + "/protocol/openid-connect/token" },
                    { "UserInfoEndpoint", issuer + "/protocol/openid-connect/userinfo" }
                };
            }
            else
            {
                //  **AuthnRequest の署名は、下流の共通設定の鍵**（*_Client.pfx）。**Keycloak のクライアントに、その証明書を登録してある**（mpas-realm.json）。
                extra = new Dictionary<string, string>()
                {
                    { "ClientID", KeycloakIdP.SamlClientId(admin.Target.Key) },
                    { "MetadataUrl", issuer + "/protocol/saml/descriptor" },
                    { "SsoEndpoint", issuer + "/protocol/saml" }
                };
            }

            HttpResponseMessage create = await IdFederationAdmin.CreateAsync(
                admin, upstreamKey, protocol, "Keycloak (" + protocol + ")", issuer, extra);

            bool created = create.StatusCode == HttpStatusCode.Found
                || create.StatusCode == HttpStatusCode.Redirect
                || create.StatusCode == HttpStatusCode.SeeOther;

            Assert.True(created, "前提: 管理画面で Keycloak を上流に足せること（" + (int)create.StatusCode + "）");
        }

        /// <summary>下流が送った SAML2 の要求で Keycloak にサインインし、下流の ACS へ送る POST の応答を得る（ACS へは送らない。#485）</summary>
        /// <param name="client">IdPClient（下流。上流の Cookie も同じ入れ物に持つ）</param>
        /// <param name="ssoUrl">Keycloak の SSO の URL（`Saml2Federation.StartAsync` が得た、`SAMLRequest` を含むもの）</param>
        /// <returns>結果（`AcsUrl`・`AcsForm`。得られなければ `AcsForm` が null）</returns>
        /// <remarks>
        /// **ブラウザがすることを、HttpClient で行う**（Keycloak のサインインの画面のフォームに、レルムの利用者を入れて送る）。
        /// 応答は、下流の ACS へ POST する自動送信のフォーム（POST Binding。mpas-realm.json の `saml.force.post.binding`）で返る。
        /// </remarks>
        public static async Task<Saml2FederationResult> SamlResponseAsync(IdPClient client, string ssoUrl)
        {
            Saml2FederationResult result = new Saml2FederationResult() { SsoUrl = ssoUrl };
            string url = ssoUrl;
            HttpResponseMessage res = await client.GetAsync(url);
            bool posted = false;

            for (int i = 0; i < 8; i++)
            {
                if (res.Headers.Location != null)
                {
                    url = res.Headers.Location.IsAbsoluteUri
                        ? res.Headers.Location.ToString()
                        : new Uri(new Uri(url), res.Headers.Location).ToString();
                    res = await client.GetAsync(url);
                    continue;
                }

                string body = await res.Content.ReadAsStringAsync();
                Dictionary<string, string> hidden = Html.HiddenInputs(body);
                string action = Html.FormAttribute(body, "action");

                if (hidden.ContainsKey("SAMLResponse") && !string.IsNullOrEmpty(action))
                {
                    result.AcsUrl = action;
                    result.AcsForm = hidden;
                    return result;
                }

                string login = Html.FormAttributeContaining(body, "name=\"username\"", "action");

                if (posted || string.IsNullOrEmpty(login))
                {
                    result.SsoBody = body;
                    result.LandedOn = url;
                    return result;
                }

                //  **Keycloak のサインインの画面**（`#kc-form-login`）。
                posted = true;
                url = login;
                res = await client.PostFormAsync(login, new Dictionary<string, string>()
                {
                    { "username", KeycloakIdP.UserName },
                    { "password", KeycloakIdP.UserPassword },
                    { "credentialId", "" }
                });
            }

            result.LandedOn = url;
            return result;
        }

        /// <summary>Keycloak へ送る HttpClient（自己署名の証明書を許す。リダイレクトを追わない）</summary>
        /// <returns>HttpClient</returns>
        public static HttpClient NewHttp()
        {
            HttpClientHandler handler = new HttpClientHandler()
            {
                AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
            };

            return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        }

        /// <summary>RP（e2e-rp）として、認可コードをトークンに引き換える</summary>
        /// <param name="code">認可コード</param>
        /// <returns>応答（JSON）。読めなければ null</returns>
        public static async Task<JsonDocument> ExchangeCodeAsync(string code)
        {
            using (HttpClient http = KeycloakIdP.NewHttp())
            {
                HttpResponseMessage res = await http.PostAsync(
                    KeycloakIdP.Issuer + "/protocol/openid-connect/token",
                    new FormUrlEncodedContent(new Dictionary<string, string>()
                    {
                        { "grant_type", "authorization_code" },
                        { "code", code },
                        { "redirect_uri", KeycloakIdP.RpRedirectUri },
                        { "client_id", KeycloakIdP.RpClientId },
                        { "client_secret", KeycloakIdP.ClientSecret(KeycloakIdP.RpClientId) }
                    }));

                string body = await res.Content.ReadAsStringAsync();

                try
                {
                    return JsonDocument.Parse(body);
                }
                catch (JsonException)
                {
                    return null;
                }
            }
        }

        #region 管理の API（鍵の入れ替え。RT-470.3）

        /// <summary>管理の API のアクセス トークン（マスター レルムの admin）</summary>
        /// <param name="http">HttpClient</param>
        /// <returns>アクセス トークン</returns>
        public static async Task<string> AdminTokenAsync(HttpClient http)
        {
            State s = KeycloakIdP.Require();

            HttpResponseMessage res = await http.PostAsync(
                s.Origin + "/realms/master/protocol/openid-connect/token",
                new FormUrlEncodedContent(new Dictionary<string, string>()
                {
                    { "grant_type", "password" },
                    { "client_id", "admin-cli" },
                    { "username", s.AdminUser },
                    { "password", s.AdminPassword }
                }));

            string body = await res.Content.ReadAsStringAsync();

            Assert.True(res.IsSuccessStatusCode, "前提: Keycloak の管理の API に入れること（" + (int)res.StatusCode + "）");

            using (JsonDocument doc = JsonDocument.Parse(body))
            {
                return doc.RootElement.GetProperty("access_token").GetString();
            }
        }

        /// <summary>今、RS256 の署名に使う鍵の kid</summary>
        /// <param name="http">HttpClient</param>
        /// <param name="token">管理の API のアクセス トークン</param>
        /// <returns>kid</returns>
        public static async Task<string> ActiveRs256KidAsync(HttpClient http, string token)
        {
            string body = await KeycloakIdP.AdminGetAsync(http, token, "/keys");

            using (JsonDocument doc = JsonDocument.Parse(body))
            {
                JsonElement active;

                if (doc.RootElement.TryGetProperty("active", out active))
                {
                    JsonElement kid;

                    if (active.TryGetProperty("RS256", out kid))
                    {
                        return kid.GetString();
                    }
                }
            }

            return null;
        }

        /// <summary>新しい鍵を、今の鍵より高い優先度で足す（鍵の入れ替え）</summary>
        /// <param name="http">HttpClient</param>
        /// <param name="token">管理の API のアクセス トークン</param>
        /// <param name="name">鍵の名前（後片付けで引く）</param>
        /// <returns>足した鍵（コンポーネント）の id</returns>
        /// <remarks>
        /// **レルムの鍵（`e2e-client-key`）の優先度は 200**（`mpas-realm.json`）。**それより高い 300 で足す**と、
        /// **以後の署名は新しい鍵**になり、古い鍵は検証のために公開され続ける（Keycloak の鍵の入れ替えの手順）。
        /// </remarks>
        public static async Task<string> AddRotatedKeyAsync(HttpClient http, string token, string name)
        {
            string realmId;

            using (JsonDocument realm = JsonDocument.Parse(await KeycloakIdP.AdminGetAsync(http, token, "")))
            {
                realmId = realm.RootElement.GetProperty("id").GetString();
            }

            string json = JsonSerializer.Serialize(new Dictionary<string, object>()
            {
                { "name", name },
                { "providerId", "rsa-generated" },
                { "providerType", "org.keycloak.keys.KeyProvider" },
                { "parentId", realmId },
                {
                    "config", new Dictionary<string, string[]>()
                    {
                        { "priority", new string[] { "300" } },
                        { "enabled", new string[] { "true" } },
                        { "active", new string[] { "true" } },
                        { "algorithm", new string[] { "RS256" } },
                        { "keySize", new string[] { "2048" } }
                    }
                }
            });

            HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Post, KeycloakIdP.AdminUrl("/components"))
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };

            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

            HttpResponseMessage res = await http.SendAsync(req);

            Assert.True(res.StatusCode == HttpStatusCode.Created,
                "前提: Keycloak に鍵を足せること（" + (int)res.StatusCode + "）");

            string location = res.Headers.Location == null ? "" : res.Headers.Location.ToString();

            return location.Substring(location.LastIndexOf('/') + 1);
        }

        /// <summary>名前で鍵（コンポーネント）を消す（後片付け。前の実行の残りも消す）</summary>
        /// <param name="http">HttpClient</param>
        /// <param name="token">管理の API のアクセス トークン</param>
        /// <param name="name">鍵の名前</param>
        /// <returns>Task</returns>
        public static async Task RemoveKeysNamedAsync(HttpClient http, string token, string name)
        {
            string body = await KeycloakIdP.AdminGetAsync(
                http, token, "/components?type=org.keycloak.keys.KeyProvider&name=" + Uri.EscapeDataString(name));

            List<string> ids = new List<string>();

            using (JsonDocument doc = JsonDocument.Parse(body))
            {
                foreach (JsonElement c in doc.RootElement.EnumerateArray())
                {
                    ids.Add(c.GetProperty("id").GetString());
                }
            }

            foreach (string id in ids)
            {
                HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Delete, KeycloakIdP.AdminUrl("/components/" + id));
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                await http.SendAsync(req);
            }
        }

        #region 管理の API（利用者。#562）

        /// <summary>レルムに利用者を足す（メアドは検証済み。必須の操作を残さない）</summary>
        /// <param name="http">HttpClient</param>
        /// <param name="token">管理の API のアクセス トークン</param>
        /// <param name="userName">利用者名</param>
        /// <param name="email">メアド</param>
        /// <param name="password">パスワード</param>
        /// <returns>足した利用者の id</returns>
        /// <remarks>
        /// **姓・名も入れる**（無いと、Keycloak の利用者のプロファイルが、サインインの後に入力を求める画面を出す）。
        /// **終わったら `DeleteUserAsync` で消す。**
        /// </remarks>
        public static async Task<string> CreateUserAsync(HttpClient http, string token, string userName, string email, string password)
        {
            string json = JsonSerializer.Serialize(new Dictionary<string, object>()
            {
                { "username", userName },
                { "email", email },
                { "emailVerified", true },
                { "enabled", true },
                { "firstName", "E2E" },
                { "lastName", userName },
                {
                    "credentials", new object[]
                    {
                        new Dictionary<string, object>() { { "type", "password" }, { "value", password }, { "temporary", false } }
                    }
                }
            });

            HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Post, KeycloakIdP.AdminUrl("/users"))
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };

            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

            HttpResponseMessage res = await http.SendAsync(req);

            Assert.True(res.StatusCode == HttpStatusCode.Created,
                "前提: Keycloak に利用者を足せること（" + (int)res.StatusCode + "）");

            string location = res.Headers.Location == null ? "" : res.Headers.Location.ToString();

            return location.Substring(location.LastIndexOf('/') + 1);
        }

        /// <summary>レルムの利用者を消す（後片付け。失敗しても投げない）</summary>
        /// <param name="http">HttpClient</param>
        /// <param name="token">管理の API のアクセス トークン</param>
        /// <param name="id">利用者の id</param>
        /// <returns>Task</returns>
        public static async Task DeleteUserAsync(HttpClient http, string token, string id)
        {
            if (string.IsNullOrEmpty(id))
            {
                return;
            }

            try
            {
                HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Delete, KeycloakIdP.AdminUrl("/users/" + id));
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                await http.SendAsync(req);
            }
            catch (HttpRequestException)
            {
                // 後片付けなので、投げない。
            }
        }

        #endregion

        #region ID 連携の一巡（HttpClient。#562）

        /// <summary>ID 連携の一巡の結果</summary>
        public sealed class Federation
        {
            /// <summary>Keycloak のサインインの画面に着いたか</summary>
            public bool AtKeycloak;

            /// <summary>下流の戻り口（OIDC の Redirect エンドポイント・SAML2 の ACS）が返した応答</summary>
            public HttpResponseMessage Callback;

            /// <summary>下流の戻り口の応答の本文（文字参照は戻してある。リダイレクトなら空）</summary>
            public string CallbackBody = "";

            /// <summary>着いた先の URL（下流の戻り口の後のリダイレクトは追わない）</summary>
            public string LandedOn;
        }

        /// <summary>
        /// 下流のサインインの画面で Keycloak との ID 連携を始め、Keycloak の利用者でサインインし、下流の戻り口へ渡す（HttpClient で）。
        /// </summary>
        /// <param name="client">IdPClient（下流。Keycloak の Cookie も同じ入れ物に持つ）</param>
        /// <param name="upstreamKey">下流の管理画面に登録した上流の鍵</param>
        /// <param name="protocol">oidc / saml2</param>
        /// <param name="userName">Keycloak の利用者名</param>
        /// <param name="password">Keycloak のパスワード</param>
        /// <param name="returnUrl">連携を始める画面の ReturnUrl（無ければ送らない。#563）</param>
        /// <returns>結果</returns>
        /// <remarks>
        /// **下流の戻り口の応答で止める**（そのリダイレクトの先（2FA の画面・戻り先）は、呼ぶ側が見る）。
        /// **Keycloak のサインインの画面（再認証のパスワードだけの画面を含む）が出たら、`AtKeycloak` を立てる。**
        /// Keycloak の応答は、リダイレクト（OIDC の query）か、自動送信のフォーム（OIDC の form_post・SAML2 の POST Binding）で来る。両方を辿る。
        /// </remarks>
        public static async Task<Federation> FederateAsync(
            IdPClient client, string upstreamKey, string protocol, string userName, string password, string returnUrl = null)
        {
            Federation result = new Federation();
            string downstream = new Uri(client.Target.BaseUrl).GetLeftPart(UriPartial.Authority);

            HttpResponseMessage login = await client.GetAsync("/Account/Login");
            string loginHtml = await login.Content.ReadAsStringAsync();

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(loginHtml) },
                { "Email", "" },
                { "Password", "" },
                { "RememberMe", "false" },
                { "submitButtonName", protocol == "oidc" ? "id_federation_signin" : "id_federation_saml2_signin" },
                { "IdpKey", upstreamKey }
            };

            if (returnUrl != null)
            {
                //  **連携を始めた画面の ReturnUrl**（戻ってきたら、ここへ返る。#563）。
                form["ReturnUrl"] = returnUrl;
            }

            HttpResponseMessage res = await client.PostFormAsync("/Account/Login", form);

            string url = client.Target.BaseUrl + "/Account/Login";
            bool posted = false;

            for (int i = 0; i < 12; i++)
            {
                if (res.Headers.Location != null)
                {
                    url = res.Headers.Location.IsAbsoluteUri
                        ? res.Headers.Location.ToString()
                        : new Uri(new Uri(url), res.Headers.Location).ToString();

                    //  **下流へ戻るリダイレクト（OIDC の query）は、戻り口の応答として受ける。**
                    if (url.StartsWith(downstream, StringComparison.OrdinalIgnoreCase) && i > 0)
                    {
                        res = await client.GetAsync(url);
                        return await KeycloakIdP.CallbackOf(result, res, url);
                    }

                    res = await client.GetAsync(url);
                    continue;
                }

                string body = await res.Content.ReadAsStringAsync();
                Dictionary<string, string> hidden = Html.HiddenInputs(body);
                string action = Html.FormAttribute(body, "action");

                //  **自動送信のフォーム**（OIDC の form_post・SAML2 の POST Binding）は、下流の戻り口へ送る。
                if (!string.IsNullOrEmpty(action)
                    && (hidden.ContainsKey("code") || hidden.ContainsKey("error") || hidden.ContainsKey("SAMLResponse")))
                {
                    url = action;
                    res = await client.PostFormAsync(action, hidden);
                    return await KeycloakIdP.CallbackOf(result, res, url);
                }

                //  **再認証の画面（`prompt=login`・`ForceAuthn`）は、利用者名の欄が無く、パスワードだけ**のことがある（#563）。
                string kcForm = Html.FormAttributeContaining(body, "name=\"username\"", "action")
                    ?? Html.FormAttributeContaining(body, "name=\"password\"", "action");

                if (posted || string.IsNullOrEmpty(kcForm))
                {
                    result.LandedOn = url;
                    result.CallbackBody = body;
                    return result;
                }

                //  **Keycloak のサインインの画面**（`#kc-form-login`）。
                result.AtKeycloak = true;
                posted = true;
                url = kcForm;
                res = await client.PostFormAsync(url, new Dictionary<string, string>()
                {
                    { "username", userName },
                    { "password", password },
                    { "credentialId", "" }
                });
            }

            result.LandedOn = url;
            return result;
        }

        /// <summary>下流の戻り口の応答を詰める</summary>
        private static async Task<Federation> CallbackOf(Federation result, HttpResponseMessage res, string url)
        {
            result.Callback = res;
            result.LandedOn = url;
            //  **文字参照を戻す**（net10.0 版の Razor は、ASCII でない文字を文字参照で書く）。
            result.CallbackBody = WebUtility.HtmlDecode(await res.Content.ReadAsStringAsync());
            return result;
        }

        #endregion

        /// <summary>レルムの管理の API の URL</summary>
        private static string AdminUrl(string path)
        {
            return KeycloakIdP.Origin + "/admin/realms/" + KeycloakIdP.Realm + path;
        }

        /// <summary>レルムの管理の API を GET する</summary>
        private static async Task<string> AdminGetAsync(HttpClient http, string token, string path)
        {
            HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Get, KeycloakIdP.AdminUrl(path));
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

            HttpResponseMessage res = await http.SendAsync(req);

            Assert.True(res.IsSuccessStatusCode, "前提: Keycloak の管理の API が応答すること（" + path + "：" + (int)res.StatusCode + "）");

            return await res.Content.ReadAsStringAsync();
        }

        #endregion

        #region 読み込み

        /// <summary>読んだ値</summary>
        private sealed class State
        {
            public string Reason;
            public string Origin;
            public string AdminUser;
            public string AdminPassword;
            public string UserName;
            public string UserPassword;
            public string UserEmail;
            public Dictionary<string, string> Secrets = new Dictionary<string, string>(StringComparer.Ordinal);
        }

        /// <summary>値を返す（読めなければ Skip）</summary>
        private static State Require()
        {
            State s = KeycloakIdP._state.Value;

            Skip.If(s.Reason != null, s.Reason);

            return s;
        }

        /// <summary>コンテナの環境変数とレルムの JSON を読む</summary>
        private static State Load()
        {
            State s = new State();

            List<string> env = ContainerTargets.ServiceEnv(KeycloakIdP.Service);

            if (env == null)
            {
                s.Reason = "Keycloak のコンテナが起動していません。container\\E2E\\2_DockerComposeUp.bat で建ててください（#470）。";
                return s;
            }

            Func<string, string> get = name =>
            {
                string e = env.FirstOrDefault(x => x.StartsWith(name + "=", StringComparison.Ordinal));
                return e == null ? null : e.Substring(name.Length + 1);
            };

            s.Origin = (get("KC_HOSTNAME") ?? "").TrimEnd('/');
            s.AdminUser = get("KC_BOOTSTRAP_ADMIN_USERNAME");
            s.AdminPassword = get("KC_BOOTSTRAP_ADMIN_PASSWORD");

            if (s.Origin == "")
            {
                s.Reason = "Keycloak のコンテナに KC_HOSTNAME がありません（container\\E2E\\docker-compose.yml）。";
                return s;
            }

            string realmPath = Path.GetFullPath(Path.Combine(
                TestEnv.ProgramsDir, "..", "..", "container", "E2E", "keycloak", "mpas-realm.json"));

            if (!File.Exists(realmPath))
            {
                s.Reason = "Keycloak のレルムの JSON が見つかりません（" + realmPath + "）。";
                return s;
            }

            using (JsonDocument realm = JsonDocument.Parse(File.ReadAllText(realmPath, Encoding.UTF8)))
            {
                JsonElement user = realm.RootElement.GetProperty("users")[0];

                s.UserName = user.GetProperty("username").GetString();
                s.UserEmail = user.GetProperty("email").GetString();
                s.UserPassword = user.GetProperty("credentials")[0].GetProperty("value").GetString();

                foreach (JsonElement client in realm.RootElement.GetProperty("clients").EnumerateArray())
                {
                    JsonElement secret;

                    if (client.TryGetProperty("secret", out secret))
                    {
                        s.Secrets[client.GetProperty("clientId").GetString()] = secret.GetString();
                    }
                }
            }

            return s;
        }

        #endregion
    }
}
