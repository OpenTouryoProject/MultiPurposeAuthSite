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
    /// </remarks>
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
    }
}
