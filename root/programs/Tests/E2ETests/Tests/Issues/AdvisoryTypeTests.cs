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
//* クラス名        ：AdvisoryTypeTests
//* クラス日本語名  ：似た製品の過去の脆弱性の型を、MPAS の同じ口に当てる E2E テスト（#597）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/29  玄人 幸道         新規（#597）
//*  2026/12/29  玄人 幸道         Keycloak の advisory の型を測る RT-597.5〜.9 を足した（#597）
//*  2026/12/29  玄人 幸道         RT-277.9 と同時に動かさない（SharedUserClientList。#597）
//*  2026/12/30  玄人 幸道         RT-597.9 の「code を返さない」を観測から検証に上げ、エラー画面になることも確かめた（#630）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>似た製品の過去の脆弱性の型を、MPAS の同じ口に当てる E2E テスト（#597）</summary>
    /// <remarks>
    /// **advisory ごとの判定は `ANALYSIS-IdP/ANALYSIS-IdP.cve.md`** に在る。ここに置くのは、
    /// **MPAS が守っているのに、測るテストが無かった型**だけである（SAML の型は `SpRoleResponseTests` の `RT-597.1`）。
    ///
    /// | ID | 型（advisory） | 測ること |
    /// |---|---|---|
    /// | **`RT-597.2`** | 資源の口で DPoP の `cnf` を確かめない（Duende IdentityServer の GHSA-v9xq-2mvm-x8xc） | **動的登録の口**も、DPoP に縛ったトークンを、正しい証明でだけ受ける |
    /// | **`RT-597.3`** | 外の URL を、ローカルの戻り先と取り違える（Duende IdentityServer の GHSA-ff4q-64jc-gx98） | サインインの後、外の戻り先（`//host`・`/\host` など）へ送らない |
    /// | **`RT-597.4`** | 引けない `request_uri` の要求で、確かめていない `redirect_uri` へ送る（Spring Authorization Server の GHSA-4r8w-73jc-3m7q） | 引けない・外部の `request_uri` の要求は、クエリの `redirect_uri` へ送らない |
    /// | **`RT-597.5`** | パスワードの変更で今のパスワードを確かめない（Keycloak の GHSA-xf46-8vvp-4hxx） | 今のパスワードが違えば断り、パスワードは変わらない |
    /// | **`RT-597.6`** | 動的登録の口が、失効させたトークンを受ける・崩れたヘッダで 500 になる（Keycloak の GHSA-v436-q368-hvgg・GHSA-cpf7-j4cf-vqx4） | どちらも 401 で、登録しない |
    /// | **`RT-597.7`** | サインアウトした前の利用者の画面が見える（Keycloak の GHSA-8xj2-47xw-q78c） | 利用者の画面に `Cache-Control: no-store` |
    /// | **`RT-597.8`** | 使ったリセットのリンクを使い回す（Keycloak の GHSA-rx66-hj7g-28h7） | 同じ code の 2 回目では、パスワードが変わらない |
    /// | **`RT-597.9`** | 同じパラメタの重ねで、許していない宛先へ送る（Keycloak の GHSA-wcvj-vpvw-9rr5） | GET の認可要求の `redirect_uri` の重ねで、攻撃者の値へ送らず、エラー画面にする（#630 で重ねを断るようにした。それまでは登録した値が先なら code を返し、観測にしていた） |
    /// </remarks>
    [Collection(SharedUserClientList.Name)]
    public class AdvisoryTypeTests : TargetTestBase
    {
        /// <summary>攻撃者のサイトの名前（どの値にも、これを入れる）</summary>
        private const string EvilHost = "evil597.example";

        /// <summary>constructor</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AdvisoryTypeTests(ITestOutputHelper output) : base(output) { }

        #region RT-597.2

        /// <summary>RT-597.2 動的登録の口も、DPoP に縛ったトークンを、正しい証明でだけ受ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59702_動的登録の口もDPoPに縛ったトークンを正しい証明でだけ受ける(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-597.2",
                    "動的登録の口（registration_endpoint）も、DPoP に縛ったトークンを、正しい証明でだけ受ける（Bearer で出す・証明なしは 401 で、登録しない）",
                    "**Duende IdentityServer は、プロトコルの口では縛りを確かめていたが、ローカル API の口の認証が `cnf` を確かめず、"
                    + "漏れた DPoP のトークンを鍵なしで使えた**（GHSA-v9xq-2mvm-x8xc）。"
                    + "**MPAS も、トークンを受ける口ごとに縛りの確かめを呼んでいる**（`/userinfo` は `RT-311.6`、`/TestResource` は `RT-425.2` が測る）ので、"
                    + "**ほかの口（動的登録）でも測る**。",
                    "RFC 9449 §7.1 / RFC 7591 §3 / #597");

                string endpoint = await DynamicClientRegistration.SkipIfNotSupportedAsync(client);
                string advertised = await DynamicClientRegistration.EndpointAsync(client);

                r.Target("POST registration_endpoint（DPoP に縛った client_credentials のトークン）");

                await client.SignInAsync();

                string apiClientId = null;
                List<string> registered = new List<string>();

                try
                {
                    r.Step("(1) 専用 scope を持つクライアントを登録し、client_credentials で、DPoP の証明を添えてトークンを取る");

                    (string ClientId, string ClientSecret) api =
                        await ManageClientRegistration.RegisterWithSecretAsync(client,
                            new Dictionary<string, string>() { { "Scopes", DynamicClientRegistration.Scope } });
                    apiClientId = api.ClientId;
                    Assert.False(string.IsNullOrEmpty(apiClientId), "前提: クライアントを登録できること");

                    JsonResponse token = await client.TokenWithDPoPAsync(new Dictionary<string, string>()
                    {
                        { "grant_type", "client_credentials" },
                        { "client_id", api.ClientId },
                        { "client_secret", api.ClientSecret },
                        { "scope", DynamicClientRegistration.Scope }
                    });

                    Assert.False(string.IsNullOrEmpty(token.AccessToken),
                        "前提: access_token が取れること（HTTP " + (int)token.StatusCode + "、" + (token.Error ?? "") + "）");
                    Assert.Equal("DPoP", token.String("token_type"));

                    string accessToken = token.AccessToken;

                    r.Step("(2) Bearer で出す（証明なし。GHSA-v9xq-2mvm-x8xc の型）");

                    JsonResponse asBearer = await AdvisoryTypeTests.RegisterAsync(client, endpoint,
                        "Bearer " + accessToken, null, "https://rp.example.com/cb5972-bearer");
                    AdvisoryTypeTests.Remember(registered, asBearer);

                    r.VerifyEqual("Bearer で出すと 401", "401", ((int)asBearer.StatusCode).ToString());
                    r.Verify("Bearer で出すと登録しない", string.IsNullOrEmpty(asBearer.String("client_id")),
                        "client_id が無い", asBearer.String("client_id") ?? "");

                    r.Step("(3) DPoP スキームだが、証明が無い");

                    JsonResponse noProof = await AdvisoryTypeTests.RegisterAsync(client, endpoint,
                        "DPoP " + accessToken, null, "https://rp.example.com/cb5972-noproof");
                    AdvisoryTypeTests.Remember(registered, noProof);

                    r.VerifyEqual("証明が無ければ 401", "401", ((int)noProof.StatusCode).ToString());
                    r.Verify("証明が無ければ登録しない", string.IsNullOrEmpty(noProof.String("client_id")),
                        "client_id が無い", noProof.String("client_id") ?? "");

                    r.Step("(4) 別の鍵（RSA）で署名した証明");

                    JsonResponse otherKey = await AdvisoryTypeTests.RegisterAsync(client, endpoint,
                        "DPoP " + accessToken, AdvisoryTypeTests.Proof(client, advertised, accessToken, es256: false),
                        "https://rp.example.com/cb5972-otherkey");
                    AdvisoryTypeTests.Remember(registered, otherKey);

                    r.VerifyEqual("別の鍵の証明なら 401", "401", ((int)otherKey.StatusCode).ToString());

                    r.Step("(5) （対照）トークンを縛った鍵の、正しい証明なら登録できる");

                    JsonResponse ok = await AdvisoryTypeTests.RegisterAsync(client, endpoint,
                        "DPoP " + accessToken, AdvisoryTypeTests.Proof(client, advertised, accessToken),
                        "https://rp.example.com/cb5972-ok");
                    AdvisoryTypeTests.Remember(registered, ok);

                    r.VerifyEqual("正しい証明なら 201", "201", ((int)ok.StatusCode).ToString());

                    r.Done();
                }
                finally
                {
                    foreach (string clientId in registered)
                    {
                        await ManageClientRegistration.RemoveOneAsync(client, clientId);
                    }

                    if (!string.IsNullOrEmpty(apiClientId))
                    {
                        await ManageClientRegistration.RemoveOneAsync(client, apiClientId);
                    }
                }
            }
        }

        /// <summary>動的登録の口へ、ヘッダを指定して送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="endpoint">口の URL（このホストへ向けたもの）</param>
        /// <param name="authorization">Authorization ヘッダの値</param>
        /// <param name="proof">DPoP ヘッダの値（null なら付けない）</param>
        /// <param name="redirectUri">登録する redirect_uri</param>
        /// <returns>JsonResponse</returns>
        private static async Task<JsonResponse> RegisterAsync(
            IdPClient client, string endpoint, string authorization, string proof, string redirectUri)
        {
            Dictionary<string, string> headers = new Dictionary<string, string>();

            if (proof != null)
            {
                headers.Add("DPoP", proof);
            }

            HttpResponseMessage res = await client.SendRawAsync(HttpMethod.Post, endpoint,
                new StringContent(DynamicClientRegistration.Metadata(redirectUri), Encoding.UTF8, "application/json"),
                authorization, headers);

            return await IdPClient.ToJsonResponseAsync(res);
        }

        /// <summary>登録できてしまったクライアントを、後片付けのために控える</summary>
        /// <param name="registered">控える先</param>
        /// <param name="res">応答</param>
        private static void Remember(List<string> registered, JsonResponse res)
        {
            string clientId = res.String("client_id");

            if (!string.IsNullOrEmpty(clientId))
            {
                registered.Add(clientId);
            }
        }

        /// <summary>DPoP の証明を作る（POST・ath 付き）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="htu">宛先（Discovery が広告する URL）</param>
        /// <param name="accessToken">ath の材料</param>
        /// <param name="es256">true なら ES256（トークンを縛った鍵）、false なら RS256（別の鍵）</param>
        /// <returns>証明</returns>
        private static string Proof(IdPClient client, string htu, string accessToken, bool es256 = true)
        {
            string ath;

            using (SHA256 sha256 = SHA256.Create())
            {
                ath = Base64Url.Encode(sha256.ComputeHash(Encoding.ASCII.GetBytes(accessToken)));
            }

            return JwsSigner.SignDPoP(client, new Dictionary<string, object>()
            {
                { "jti", Guid.NewGuid().ToString("N") },
                { "htm", "POST" },
                { "htu", htu },
                { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() },
                { "ath", ath }
            }, es256);
        }

        #endregion

        #region RT-597.3

        /// <summary>RT-597.3 サインインの後、外の戻り先へ送らない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59703_サインインの後に外の戻り先へ送らない(string targetKey)
        {
            //  **サインインを何度も繰り返すので、使い捨ての利用者で回す**（共有のテスト利用者のセッションを増やさない）。
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e597_"))
            {
                TestReport r = this.Report("RT-597.3",
                    "サインインの画面の ReturnUrl に外の URL（絶対 URI・//host・/\\host・\\\\host・制御文字を挟んだ /\\t/host・~//host・~/\\host）を入れても、サインインの後にそこへ送らない",
                    "**Duende IdentityServer は、ローカルの URL かを確かめる関数が、外の URL をローカルと判定し、"
                    + "サインインの画面の後に第三者のサイトへ送った**（GHSA-ff4q-64jc-gx98。回避の手立てとして `IsLocalUrl` を挙げる）。"
                    + "**MPAS の両版は `Url.IsLocalUrl` で確かめる**（ローカルでなければ Home）。"
                    + "**ブラウザは URL の中のタブ・改行を捨て、`\\` を `/` と読む**ので、`Location` の生の値で見る。"
                    + "**サインインに失敗する送信は `RT-488.16` が測る**ので、ここでは成功させる。",
                    "RFC 9700 §4.11.1 / OWASP ASVS 5.0.0 3.7.2 / #597");

                r.Target("POST /Account/Login（ReturnUrl に外の URL）");

                string[] returnUrls = new string[]
                {
                    "https://" + AdvisoryTypeTests.EvilHost + "/597",
                    "//" + AdvisoryTypeTests.EvilHost + "/597",
                    "/\\" + AdvisoryTypeTests.EvilHost + "/597",
                    "\\\\" + AdvisoryTypeTests.EvilHost + "/597",
                    "/\t/" + AdvisoryTypeTests.EvilHost + "/597",
                    "~//" + AdvisoryTypeTests.EvilHost + "/597",
                    "~/\\" + AdvisoryTypeTests.EvilHost + "/597",
                };

                foreach (string returnUrl in returnUrls)
                {
                    string shown = returnUrl.Replace("\t", "\\t");

                    r.Step("ReturnUrl = " + shown + " でサインインする");

                    using (IdPClient client = user.Client())
                    {
                        string location = await AdvisoryTypeTests.SignInWithReturnUrlAsync(client, returnUrl);

                        Assert.True(location != null, "前提: サインインできること（ReturnUrl = " + shown + "）");

                        r.Verify("ReturnUrl = " + shown + " : 外のサイトへ送らない",
                            AdvisoryTypeTests.IsSameSite(client, location),
                            "このサイトの URL", AdvisoryTypeTests.Show(location));
                    }
                }

                r.Done();
            }
        }

        /// <summary>ReturnUrl を付けてサインインし、応答の Location の生の値を返す（入れなければ null）</summary>
        /// <param name="client">IdPClient（サインインしていないもの）</param>
        /// <param name="returnUrl">ReturnUrl</param>
        /// <returns>Location の生の値（入れなければ null）</returns>
        private static async Task<string> SignInWithReturnUrlAsync(IdPClient client, string returnUrl)
        {
            HttpResponseMessage get = await client.GetAsync("/Account/Login");
            string html = await get.Content.ReadAsStringAsync();

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", Html.Antiforgery(html) },
                { "Email", client.DefaultUserName },
                { "Password", client.Config.Get("TestUserPWD") },
                { "RememberMe", "false" },
                { "ReturnUrl", returnUrl },
                { "submitButtonName", "normal_signin" }
            };

            HttpResponseMessage post = await client.PostFormAsync("/Account/Login", form);

            //  **`Headers.Location` は `Uri` に直した値**なので、制御文字や `\` が見えなくなる。生の値を読む。
            return post.Headers.NonValidated.TryGetValues("Location", out HeaderStringValues values)
                ? values.FirstOrDefault() : null;
        }

        /// <summary>ブラウザが、このサイトの中の URL として読むか</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="location">Location の生の値</param>
        /// <returns>このサイトの中なら true</returns>
        /// <remarks>
        /// **ブラウザは、URL の中のタブ・改行を捨て、`\` を `/` と読む**（WHATWG URL Standard）。
        /// **その読み方に直してから、ホストを持つか（`//` で始まるか・スキームを持つか）を見る。**
        /// スキームを持つなら、このサイトと同じホストに限る。
        /// </remarks>
        private static bool IsSameSite(IdPClient client, string location)
        {
            if (string.IsNullOrEmpty(location))
            {
                return false;
            }

            string asBrowser = new string(location.Where(c => c != '\t' && c != '\n' && c != '\r').ToArray())
                .Trim().Replace('\\', '/');

            if (asBrowser.StartsWith("//", StringComparison.Ordinal))
            {
                return false;
            }

            if (asBrowser.StartsWith("/", StringComparison.Ordinal))
            {
                return true;
            }

            if (Uri.TryCreate(asBrowser, UriKind.Absolute, out Uri absolute))
            {
                Uri site = new Uri(client.ToLocalUrl("/"));

                return (absolute.Scheme == Uri.UriSchemeHttp || absolute.Scheme == Uri.UriSchemeHttps)
                    && string.Equals(absolute.Host, site.Host, StringComparison.OrdinalIgnoreCase)
                    && absolute.Port == site.Port;
            }

            //  **相対の参照（`evil.example/x` など）は、今の URL の下の URL** になる。
            return !asBrowser.Contains(":");
        }

        /// <summary>報告に出す形（制御文字を見える形にする）</summary>
        /// <param name="location">Location の生の値</param>
        /// <returns>表示</returns>
        private static string Show(string location)
        {
            return (location ?? "(無い)").Replace("\t", "\\t").Replace("\n", "\\n").Replace("\r", "\\r");
        }

        #endregion

        #region RT-597.4

        /// <summary>RT-597.4 引けない・外部の request_uri の要求は、クエリの redirect_uri へ送らない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59704_引けないrequest_uriの要求はクエリのredirect_uriへ送らない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-597.4",
                    "引けない request_uri（この OP の urn: だが預けていない）・外部の request_uri の認可要求に、登録していない redirect_uri を付けても、そこへ送らず、エラー画面にする",
                    "**Spring Authorization Server は、認可エンドポイントで `request_uri` を十分に確かめず、"
                    + "誤った `request_uri` と確かめていない `redirect_uri` の要求で、任意のサイトへ送った**（GHSA-4r8w-73jc-3m7q）。"
                    + "**MPAS は、`request_uri` を引けなければ、`redirect_uri` を照合する前に断り、RP へ返さずエラー画面にする**（#362）。"
                    + "**使い切った `request_uri` は `RT-188.4`・`RT-413.2`、外部の `request_uri` は `RT-362.1` が測るが、"
                    + "どれも登録した `redirect_uri` で送っていた**ので、攻撃者の `redirect_uri` で測る。",
                    "OIDC Core 1.0 §3.1.2.6 / RFC 9126 §4 / RFC 6749 §4.1.2.1 / #362 / #597");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                string evilRedirectUri = "https://" + AdvisoryTypeTests.EvilHost + "/cb597";

                r.Target("GET /authorize（request_uri と、登録していない redirect_uri）");

                await client.SignInAsync();

                Dictionary<string, string> cases = new Dictionary<string, string>()
                {
                    { "引けない request_uri（この OP の urn:）", "urn:ietf:params:oauth:request_uri:e2e597-" + Guid.NewGuid().ToString("N") },
                    { "外部の request_uri", "https://" + AdvisoryTypeTests.EvilHost + "/ro597" },
                };

                foreach (KeyValuePair<string, string> c in cases)
                {
                    r.Step(c.Key + " ＋ redirect_uri=" + evilRedirectUri + " で認可を要求する");

                    AuthZResponse res = await client.AuthorizeAsync(new Dictionary<string, string>()
                    {
                        { "client_id", reg.ClientId },
                        { "response_type", "code" },
                        { "scope", "openid" },
                        { "redirect_uri", evilRedirectUri },
                        { "state", "s597" },
                        { "request_uri", c.Value },
                    });

                    bool toEvil = res.Redirected
                        && res.Location.IndexOf(AdvisoryTypeTests.EvilHost, StringComparison.OrdinalIgnoreCase) >= 0;

                    r.Verify(c.Key + " : 攻撃者の redirect_uri へ送らない", !toEvil,
                        "送らない", res.Redirected ? res.Location : "リダイレクトしない（HTTP " + (int)res.StatusCode + "）");
                    r.Verify(c.Key + " : RP へ返さず、エラー画面にする（#362）", !res.Redirected,
                        "リダイレクトしない", res.Redirected ? "**" + res.Location + "**" : "リダイレクトしない（HTTP " + (int)res.StatusCode + "）");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-597.5

        /// <summary>RT-597.5 パスワードの変更は、今のパスワードが違えば断り、パスワードは変わらない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59705_パスワードの変更は今のパスワードが違えば断る(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e5975_"))
            using (IdPClient client = user.Client())
            {
                TestReport r = this.Report("RT-597.5",
                    "パスワードの変更（/Manage/ChangePassword）は、今のパスワードが違えば断り、パスワードは変わらない",
                    "**Keycloak は、パスワードの変更で今のパスワードを確かめなかった**（GHSA-xf46-8vvp-4hxx）。"
                    + "**MPAS は今のパスワードを確かめる（`ChangePasswordAsync`）が、違うときに断ることを測るテストが無かった**（THR-ASVS-6.2.3）。",
                    "OWASP ASVS 5.0.0 6.2.3 / #597");

                string password = client.Config.Get("TestUserPWD");
                string newPassword = password + "5975";

                r.Target("POST /Manage/ChangePassword（使い捨ての利用者 " + user.UserName + "）");

                await client.SignInAsync();

                r.Step("(1) 誤った今のパスワードで、新しいパスワードを送る");

                string html = await client.GetStringAsync("/Manage/ChangePassword");
                HttpResponseMessage res = await client.PostFormAsync("/Manage/ChangePassword", new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", Html.Antiforgery(html) },
                    { "OldPassword", "WRONG-" + password },
                    { "NewPassword", newPassword },
                    { "ConfirmPassword", newPassword }
                });
                string body = await res.Content.ReadAsStringAsync();

                r.Verify("変更の画面を出し直す（入力欄が残る）",
                    res.StatusCode == HttpStatusCode.OK && Html.HasField(body, "OldPassword"),
                    "入力欄が在る", "HTTP " + (int)res.StatusCode + " " + Html.Describe(body));

                r.Step("(2) 新しいパスワードではサインインできず、今のパスワードでできる");

                using (IdPClient withNew = user.Client())
                {
                    bool signedIn = await withNew.TrySignInAsync(user.UserName, newPassword);
                    r.Verify("新しいパスワードでは入れない", !signedIn, "入れない", signedIn ? "**入れた**" : "入れなかった");
                }

                using (IdPClient withOld = user.Client())
                {
                    bool signedIn = await withOld.TrySignInAsync(user.UserName, password);
                    r.Verify("今のパスワードで入れる", signedIn, "入れる", signedIn ? "入れた" : "**入れなかった**");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-597.6

        /// <summary>RT-597.6 動的登録の口は、失効させたトークンと、崩れた Authorization ヘッダを 401 で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59706_動的登録の口は失効させたトークンと崩れたAuthorizationを断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-597.6",
                    "動的登録の口（registration_endpoint）は、失効させたアクセス トークンと、崩れた Authorization ヘッダを 401 で断り、登録しない",
                    "**Keycloak の動的登録の口は、失効させたトークンを受け**（GHSA-v436-q368-hvgg）、"
                    + "**崩れた `Authorization: Bearer` で 500 になった**（GHSA-cpf7-j4cf-vqx4）。"
                    + "**MPAS は、アクセス トークンの検証（`CmnAccessToken.VerifyAccessToken`）で失効を見る**が、"
                    + "**失効の後に使えないことは `/userinfo` 側（`EX-2.1`）で、崩れたヘッダは `/userinfo`（`RT-488.8`）で測っていた**ので、この口でも測る。",
                    "RFC 7009 §2 / RFC 7591 §3 / RFC 6750 §3.1 / #597");

                string endpoint = await DynamicClientRegistration.SkipIfNotSupportedAsync(client);

                r.Target("POST registration_endpoint（client_credentials の Bearer のトークン）");

                await client.SignInAsync();

                string apiClientId = null;
                List<string> registered = new List<string>();

                try
                {
                    r.Step("(1) 専用 scope を持つクライアントを登録し、client_credentials でトークンを 2 つ取る");

                    (string ClientId, string ClientSecret) api =
                        await ManageClientRegistration.RegisterWithSecretAsync(client,
                            new Dictionary<string, string>() { { "Scopes", DynamicClientRegistration.Scope } });
                    apiClientId = api.ClientId;
                    Assert.False(string.IsNullOrEmpty(apiClientId), "前提: クライアントを登録できること");

                    Dictionary<string, string> grant = new Dictionary<string, string>()
                    {
                        { "grant_type", "client_credentials" },
                        { "client_id", api.ClientId },
                        { "client_secret", api.ClientSecret },
                        { "scope", DynamicClientRegistration.Scope }
                    };

                    JsonResponse revokedToken = await client.TokenAsync(grant);
                    JsonResponse liveToken = await client.TokenAsync(grant);

                    Assert.False(string.IsNullOrEmpty(revokedToken.AccessToken) || string.IsNullOrEmpty(liveToken.AccessToken),
                        "前提: access_token が取れること（HTTP " + (int)revokedToken.StatusCode + "、" + (revokedToken.Error ?? "") + "）");

                    r.Step("(2) 1 つ目のトークンを /revoke で失効させる");

                    JsonResponse revoke = await client.RevokeAsync(new Dictionary<string, string>()
                    {
                        { "token", revokedToken.AccessToken },
                        { "token_type_hint", "access_token" },
                        { "client_id", api.ClientId },
                        { "client_secret", api.ClientSecret }
                    });

                    Assert.True((int)revoke.StatusCode == 200, "前提: 失効させられること（HTTP " + (int)revoke.StatusCode + "）");

                    r.Step("(3) 失効させたトークンで登録する（GHSA-v436-q368-hvgg の型）");

                    JsonResponse withRevoked = await AdvisoryTypeTests.RegisterAsync(client, endpoint,
                        "Bearer " + revokedToken.AccessToken, null, "https://rp.example.com/cb5976-revoked");
                    AdvisoryTypeTests.Remember(registered, withRevoked);

                    r.VerifyEqual("失効させたトークンは 401", "401", ((int)withRevoked.StatusCode).ToString());
                    r.Verify("失効させたトークンでは登録しない", string.IsNullOrEmpty(withRevoked.String("client_id")),
                        "client_id が無い", withRevoked.String("client_id") ?? "");

                    r.Step("(4) 崩れた Authorization ヘッダで登録する（GHSA-cpf7-j4cf-vqx4 の型）");

                    Dictionary<string, string> broken = new Dictionary<string, string>()
                    {
                        { "Bearer だけ", "Bearer" },
                        { "Bearer の後の空白が 2 つ", "Bearer  e2e-token" },
                        { "JWT でない値", "Bearer not-a-jwt" },
                        { "知らない方式", "Basic ZTJlOmUyZQ==" },
                    };

                    int n = 0;

                    foreach (KeyValuePair<string, string> b in broken)
                    {
                        JsonResponse res = await AdvisoryTypeTests.RegisterAsync(client, endpoint,
                            b.Value, null, "https://rp.example.com/cb5976-broken" + (n++).ToString());
                        AdvisoryTypeTests.Remember(registered, res);

                        r.VerifyEqual(b.Key + " : 401（500 にしない）", "401", ((int)res.StatusCode).ToString());
                        r.Verify(b.Key + " : 登録しない", string.IsNullOrEmpty(res.String("client_id")),
                            "client_id が無い", res.String("client_id") ?? "");
                    }

                    r.Step("(5) （対照）失効させていないトークンなら登録できる");

                    JsonResponse ok = await AdvisoryTypeTests.RegisterAsync(client, endpoint,
                        "Bearer " + liveToken.AccessToken, null, "https://rp.example.com/cb5976-ok");
                    AdvisoryTypeTests.Remember(registered, ok);

                    r.VerifyEqual("失効させていないトークンなら 201", "201", ((int)ok.StatusCode).ToString());

                    r.Done();
                }
                finally
                {
                    foreach (string clientId in registered)
                    {
                        await ManageClientRegistration.RemoveOneAsync(client, clientId);
                    }

                    if (!string.IsNullOrEmpty(apiClientId))
                    {
                        await ManageClientRegistration.RemoveOneAsync(client, apiClientId);
                    }
                }
            }
        }

        #endregion

        #region RT-597.7

        /// <summary>RT-597.7 利用者の画面の応答は、ブラウザに保管させない（Cache-Control: no-store）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59707_利用者の画面はブラウザに保管させない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-597.7",
                    "利用者の管理の画面（/Manage/*）の応答に、Cache-Control: no-store が付く",
                    "**Keycloak は、サインアウトした前の利用者の個人の情報が、次の利用者に見えた**（GHSA-8xj2-47xw-q78c）。"
                    + "**共用の端末で「戻る」を押すと、ブラウザが保管した画面が出る。** "
                    + "**MPAS の両版は `no-store` を付けている**が、測るテストが無かった。",
                    "OWASP ASVS 5.0.0 14.3.2 / RFC 9111 §5.2.2.5 / #597");

                r.Target("GET /Manage/Index・/Manage/ChangePassword（サインインした利用者）");

                foreach (string path in new[] { "/Manage/Index", "/Manage/ChangePassword" })
                {
                    HttpResponseMessage res = await client.GetAsync(path);
                    CacheControlHeaderValue cc = res.Headers.CacheControl;

                    Assert.True(res.StatusCode == HttpStatusCode.OK, "前提: " + path + " が開くこと（HTTP " + (int)res.StatusCode + "）");

                    r.Verify(path + " : Cache-Control に no-store", cc != null && cc.NoStore,
                        "no-store", cc == null ? "**Cache-Control が無い**" : cc.ToString());
                }

                r.Done();
            }
        }

        #endregion

        #region RT-597.8

        /// <summary>RT-597.8 使ったパスワードのリセットのリンクは、もう一度は使えない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59708_使ったリセットのリンクはもう一度は使えない(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e5978_"))
            using (IdPClient client = user.Client())
            {
                MailOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-597.8",
                    "パスワードのリセットのリンク（code）でリセットした後、同じリンクでもう一度リセットしても、パスワードは変わらない",
                    "**Keycloak は、使い切りの記録を消させて、使ったアクション トークン（リセットのリンク）を使い回せた**（GHSA-rx66-hj7g-28h7）。"
                    + "**MPAS のリセットの code は、利用者の管理の部品のトークンで、リセットすると SecurityStamp が変わるので、同じ code はもう通らない。** "
                    + "**1 回目が通ることは `RT-294.27`、誤った code は `RT-294.33` が測るが、使った code の 2 回目は測っていなかった。**",
                    "OWASP ASVS 5.0.0 6.4.1 / #597");

                string password = client.Config.Get("TestUserPWD");
                string first = password + "59781";
                string second = password + "59782";

                r.Target("POST /Account/ForgotPassword → /Account/ResetPassword を 2 回（使い捨ての利用者 " + user.UserName + "）");

                r.Step("(1) パスワードの失念を送り、リセットのメールを読む");

                string forgotHtml = await client.GetStringAsync("/Account/ForgotPassword");
                await client.PostFormAsync("/Account/ForgotPassword", new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", Html.Antiforgery(forgotHtml) },
                    { "Email", user.Email }
                });

                MailOutbox.Message mail = await MailOutbox.WaitForAsync(
                    client.Target, user.Email, "ResetPassword", TimeSpan.FromSeconds(30));
                Assert.True(mail != null, "前提: リセットのメールが届くこと");

                string link = MailOutbox.FindUrl(mail, "/Account/ResetPassword");
                Assert.False(string.IsNullOrEmpty(link), "前提: 本文にリセットのリンクが在ること");

                r.Step("(2) リンクを踏んで、1 回目のリセットをする");

                string page = await (await client.GetAsync(client.ToLocalUrl(link))).Content.ReadAsStringAsync();
                Dictionary<string, string> form = Html.HiddenInputs(page);
                Assert.True(Html.HasField(page, "Password"), "前提: リセットの画面が開くこと");

                Dictionary<string, string> firstForm = new Dictionary<string, string>(form)
                {
                    ["Email"] = user.Email,
                    ["Password"] = first,
                    ["ConfirmPassword"] = first
                };
                HttpResponseMessage firstReset = await client.PostFormAsync("/Account/ResetPassword", firstForm);
                string firstBody = await firstReset.Content.ReadAsStringAsync();
                Assert.True(firstReset.StatusCode == HttpStatusCode.OK && !Html.HasField(firstBody, "ConfirmPassword"),
                    "前提: 1 回目のリセットが通ること（" + Html.Describe(firstBody) + "）");

                r.Step("(3) 同じ code で、もう一度リセットする");

                HttpResponseMessage again = await client.GetAsync(client.ToLocalUrl(link));
                string againBody = await again.Content.ReadAsStringAsync();

                r.Verify("同じリンクを踏んでも、リセットの画面にならない", !Html.HasField(againBody, "ConfirmPassword"),
                    "入力欄が無い", Html.Describe(againBody));

                Dictionary<string, string> secondForm = new Dictionary<string, string>(form)
                {
                    ["Email"] = user.Email,
                    ["Password"] = second,
                    ["ConfirmPassword"] = second
                };
                await client.PostFormAsync("/Account/ResetPassword", secondForm);

                r.Step("(4) パスワードは 1 回目のまま");

                using (IdPClient withSecond = user.Client())
                {
                    bool signedIn = await withSecond.TrySignInAsync(user.UserName, second);
                    r.Verify("2 回目のパスワードでは入れない", !signedIn, "入れない", signedIn ? "**入れた**" : "入れなかった");
                }

                using (IdPClient withFirst = user.Client())
                {
                    bool signedIn = await withFirst.TrySignInAsync(user.UserName, first);
                    r.Verify("1 回目のパスワードで入れる", signedIn, "入れる", signedIn ? "入れた" : "**入れなかった**");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-597.9

        /// <summary>RT-597.9 GET の認可要求で redirect_uri が 2 回あれば、攻撃者の値へ送らず、エラー画面にする</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT59709_GETの認可要求でredirect_uriが2回あっても攻撃者の値へ送らない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-597.9",
                    "GET の認可要求で redirect_uri が 2 回（登録した値と攻撃者の値）あれば、どちらの順でも、攻撃者の値へ送らず、code も返さず、エラー画面になる",
                    "**Keycloak は、同じパラメタの重ねと広い登録の組み合わせで、許していない宛先へ送った**（GHSA-wcvj-vpvw-9rr5）。"
                    + "**RFC 6749 §3.1 は、パラメタを 2 回含めてはならないとする。** "
                    + "**POST の認可要求と PAR の重ねは `RT-359.*`・`RT-294.79` が測るが、GET のクエリの重ねは測っていなかった。** "
                    + "**測ってみると、GET は重ねを断らず、登録した値が先なら code を返した**（2 回目を捨てる。攻撃者の値へは送らない）。**#630 で、重ねを断るようにした。**",
                    "RFC 6749 §3.1 / RFC 6749 §3.1.2.4 / #597 / #630");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                string evilRedirectUri = "https://" + AdvisoryTypeTests.EvilHost + "/cb5979";

                r.Target("GET /authorize（redirect_uri を 2 回）");

                await client.SignInAsync();

                Dictionary<string, string[]> cases = new Dictionary<string, string[]>()
                {
                    { "登録した値 → 攻撃者の値", new[] { reg.RedirectUri, evilRedirectUri } },
                    { "攻撃者の値 → 登録した値", new[] { evilRedirectUri, reg.RedirectUri } },
                };

                foreach (KeyValuePair<string, string[]> c in cases)
                {
                    r.Step(c.Key + " の順で、redirect_uri を 2 回付けて認可を要求する");

                    string query = "client_id=" + WebUtility.UrlEncode(reg.ClientId)
                        + "&response_type=code&scope=openid&state=s5979"
                        + "&redirect_uri=" + WebUtility.UrlEncode(c.Value[0])
                        + "&redirect_uri=" + WebUtility.UrlEncode(c.Value[1]);

                    AuthZResponse res = await IdPClient.ToAuthZResponseAsync(await client.GetAsync("/authorize?" + query));
                    string location = res.Location ?? "";

                    r.Verify(c.Key + " : 攻撃者の値へ送らない",
                        location.IndexOf(AdvisoryTypeTests.EvilHost, StringComparison.OrdinalIgnoreCase) < 0,
                        "送らない", res.Redirected ? location : "リダイレクトしない（HTTP " + (int)res.StatusCode + "）");
                    //  **#630 で、重ねを断るようにした**（以前は登録した値が先なら code を返した。観測から検証に上げた）。
                    r.Verify(c.Key + " : code を返さず、エラー画面になる（RFC 6749 §3.1・§4.1.2.1。#630）",
                        string.IsNullOrEmpty(res.Code) && !res.Redirected && (res.Body ?? "").Contains("text-danger"),
                        "code 無し・エラー画面",
                        string.IsNullOrEmpty(res.Code)
                            ? (res.Redirected ? "リダイレクトした（" + location + "）" : Html.Describe(res.Body))
                            : "**code を返した**（" + location.Split('?')[0] + "）");
                }

                r.Done();
            }
        }

        #endregion
    }
}
