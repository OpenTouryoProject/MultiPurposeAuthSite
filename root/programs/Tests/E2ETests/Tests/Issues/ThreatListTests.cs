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
//* クラス名        ：ThreatListTests
//* クラス日本語名  ：RT-486 脅威の一覧（ANALYSIS-IdP.threat.md）で、測るテストが無かった脅威
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/14  玄人 幸道         新規。RT-486.1（redirect_uri の変種）・RT-486.2（/userinfo はクエリ・フォームのアクセス トークンを受けない）・RT-486.3（ID 連携の戻りは、iss の違う認可応答を断る）・RT-486.4（ID 連携の上流への要求に、S256 の PKCE と nonce を付ける）（#486）
//*  2026/12/14  玄人 幸道         RT-486.5（client_assertion のヘッダの鍵・none・HS256 を使わない）・RT-486.6（/userinfo は ID トークンを受けない）（#486）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-486 脅威の一覧（`ANALYSIS-IdP.threat.md`）で、**測るテストが無かった脅威**（#486）。
    /// </summary>
    /// <remarks>
    /// **脅威の ID（`THR-…`）ごとに 1 つ**。脅威の一覧の「E2E」の列から、ここを指す。
    ///
    /// | | 脅威 | 測ること |
    /// |---|---|---|
    /// | **`RT-486.1`** | `THR-RFC9700-4.1-1`・`THR-RFC9700-4.11-2` | **登録の値に付け足した・言い換えた `redirect_uri` に、`code` を返さず、リダイレクトもしない** |
    /// | **`RT-486.2`** | `THR-RFC9700-4.3-2` | **`/userinfo` は、クエリとフォームのアクセス トークンを受けない**（`Authorization` ヘッダだけ） |
    /// | **`RT-486.3`** | `THR-RFC9700-4.4-2` | **ID 連携の戻りは、`iss` の違う認可応答を断る**（`iss` の無い応答を受ける不適合は #549。直すときに `RT-549` で測る） |
    /// | **`RT-486.4`** | `THR-RFC9700-4.5-2` | **ID 連携の上流への認可要求に、S256 の PKCE・`nonce`・`state` を付ける** |
    /// | **`RT-486.5`** | `THR-RFC8725-2.1-1`・`THR-RFC8725-2.9-1` | **`client_assertion` を、ヘッダの `jwk`・`jku`・`x5u` の鍵や、`none`・HS256 で確かめない。`kid` に SQL の形の値があっても断るだけ** |
    /// | **`RT-486.6`** | `THR-RFC8725-2.8-2` | **`/userinfo` は、OP が出した ID トークンをアクセス トークンとして受けない** |
    ///
    /// **仕様と合わないと分かった脅威は、ここに入れずに起票する**（#469 と同じ。直す Issue で `RT-<Issue>` として入れる）。
    /// </remarks>
    public class ThreatListTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ThreatListTests(ITestOutputHelper output) : base(output) { }

        #region RT-486.1

        /// <summary>RT-486.1 登録の値に付け足した・言い換えた redirect_uri に、code を返さず、リダイレクトもしない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48601_付け足した言い換えたredirect_uriにcodeを返さない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-486.1",
                    "登録の値に、クエリ・パス・文字を付け足した `redirect_uri`、空のフラグメント（`#_`）を付けた `redirect_uri`、`/../` で言い換えた `redirect_uri`、"
                    + "別のホストのパスに登録の値を含む `redirect_uri` には、`code` を返さず、どこへもリダイレクトしない",
                    "**RFC 9700 §4.1.1 は、パターン・前方一致の照合を悪用して、攻撃者の URI へ `code` を送らせる攻撃を挙げ、完全な文字列の一致を求める。**"
                    + "**組が正しくないときは、エラーでも自動でリダイレクトしない**（§4.11.2・RFC 6749 §4.1.2.1）。"
                    + "`RT-306.2` は登録に無い値と前方一致を、`RT-245.4` は大文字小文字を測るが、付け足し・言い換えの形は測っていなかった。"
                    + "(2) の対照（登録の値そのものなら `code` が返る）が無いと、どの値でも断る状態と区別できない。",
                    "RFC 9700 §4.1.1 / RFC 9700 §4.11.2 / RFC 6749 §4.1.2.1 / THR-RFC9700-4.1-1 / THR-RFC9700-4.11-2 / #486");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                string registered = reg.RedirectUri;

                r.Target("GET /authorize（" + KnownClients.MvcSample + "、response_type=code、登録の redirect_uri は " + registered + "）");

                r.Step("(1) 登録の値を付け足した・言い換えた redirect_uri で認可を求める");

                string[] variants = new string[]
                {
                    registered + "?redirect_to=https%3A%2F%2Fevil.example%2F",
                    registered + "/x",
                    registered + "x",
                    registered + "#_",
                    registered + "/../x",
                    registered.Replace("https://", "https://evil.example/."),
                };

                int i = 0;
                foreach (string variant in variants)
                {
                    i++;
                    AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid", "state-rt4861-" + i, "nonce-rt4861-" + i, variant);

                    r.Verify("`" + variant + "` には code を返さず、リダイレクトしない",
                        string.IsNullOrEmpty(authz.Code) && !authz.Redirected,
                        "code 無し・リダイレクト無し",
                        (string.IsNullOrEmpty(authz.Code) ? "code 無し" : "**code を返した**")
                        + "・" + (authz.Redirected ? "**" + authz.Location + " へリダイレクトした**" : "リダイレクト無し"));
                }

                r.Step("(2)（対照）登録の値そのものなら、code が返る");

                AuthZResponse control = await Flows.AuthorizeCodeAsync(
                    client, reg, "openid", "state-rt4861-c", "nonce-rt4861-c", registered);

                r.Verify("登録の値には code を返す", !string.IsNullOrEmpty(control.Code),
                    "code を返す", string.IsNullOrEmpty(control.Code) ? "**返さない**（" + control.ToString() + "）" : "code を返す");
            }
        }

        #endregion

        #region RT-486.2

        /// <summary>RT-486.2 /userinfo は、クエリとフォームのアクセス トークンを受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48602_userinfoはクエリとフォームのアクセストークンを受けない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-486.2",
                    "`/userinfo` は、URL のクエリ（`access_token`）とフォームの本文（`access_token`）で送ったアクセス トークンを受けず、401 を返す。`Authorization` ヘッダなら受ける",
                    "**RFC 9700 §4.3.2 は、アクセス トークンを URL のクエリで資源へ送ると、ブラウザの履歴・ログに残ることを挙げる**（RFC 6750 §2.3 は、クエリの方法を使わないことを勧める）。"
                    + "**MPAS の資源の口は `Authorization` ヘッダ（RFC 6750 §2.1）だけを読む**ので、ほかの方法で送ったトークンを受けないことを測る。"
                    + "(3) の対照（同じトークンをヘッダで送れば通る）が無いと、トークンそのものが使えない状態と区別できない。",
                    "RFC 9700 §4.3.2 / RFC 6750 §2.1 / RFC 6750 §2.3 / THR-RFC9700-4.3-2 / #486");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample, "openid email");

                Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: アクセス トークンが返ること");

                r.Target("GET・POST /userinfo（" + KnownClients.MvcSample + " の認可コード フローで得たアクセス トークン）");

                r.Step("(1) クエリの access_token で GET する");

                HttpResponseMessage query = await client.GetAsync("/userinfo?access_token=" + Uri.EscapeDataString(token.AccessToken));

                r.VerifyEqual("クエリのトークンは 401", "401", ((int)query.StatusCode).ToString());

                r.Step("(2) フォームの本文の access_token で POST する");

                HttpResponseMessage form = await client.SendRawAsync(HttpMethod.Post, "/userinfo",
                    new FormUrlEncodedContent(new List<KeyValuePair<string, string>>()
                    {
                        new KeyValuePair<string, string>("access_token", token.AccessToken)
                    }), null);

                r.VerifyEqual("フォームのトークンは 401", "401", ((int)form.StatusCode).ToString());

                r.Step("(3)（対照）同じトークンを Authorization ヘッダで送ると、通る");

                JsonResponse header = await client.UserInfoAsync(token.AccessToken);

                r.Verify("ヘッダのトークンは通る", (int)header.StatusCode == 200,
                    "通る", (int)header.StatusCode == 200 ? "通る" : "**通らない**（" + (int)header.StatusCode + "）");
            }
        }

        #endregion

        #region RT-486.3

        /// <summary>RT-486.3 ID 連携の戻りは、iss の違う認可応答を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48603_ID連携の戻りはissの違う認可応答を断る(string targetKey)
        {
            TestReport r = this.Report("RT-486.3",
                "ID 連携の戻りで、上流の認可応答の `iss` を別の値に変えると、サインインしない。変えなければサインインする",
                "**RFC 9700 §4.4 のミックスアップ（攻撃者の AS へ向けた要求の戻りに、正しい上流の応答が届く）を、MPAS がクライアントの役で防ぐ。**"
                + "**RFC 9207 §2.4 は、クライアントに、認可応答の `iss` を、要求を送った認可サーバの issuer と単純な文字列の比較で照合し、違えば断ることを求める。**"
                + "`RT-140.*` は ID 連携が成り立つことを測るが、`iss` の照合は測っていなかった。"
                + "**`iss` の無い応答を受ける不適合（#549）は、ここでは測らない**（直す Issue で測る）。"
                + "(1) の対照（変えなければサインインする）が無いと、戻りがそもそも通らない状態と区別できない。",
                "RFC 9207 §2.4 / RFC 9700 §4.4 / THR-RFC9700-4.4-2 / #486");

            r.Target("POST /Account/IDFederationRedirectEndPoint（container/E2E の上流の form_post の応答を送る）");

            r.Step("(1)（対照）上流の応答をそのまま送ると、サインインする");

            bool intact = await this.FederateWithIssAsync(targetKey, null);

            r.Verify("そのままの応答ではサインインする", intact,
                "サインインする", intact ? "サインインする" : "**サインインしない**");

            r.Step("(2) 上流の応答の iss を https://evil.example に変えて送ると、サインインしない");

            bool altered = await this.FederateWithIssAsync(targetKey, "https://evil.example");

            r.Verify("iss の違う応答ではサインインしない", !altered,
                "サインインしない", altered ? "**サインインした**" : "サインインしない");
        }

        /// <summary>ID 連携を始め、上流の応答の iss を替えて戻りへ送り、サインインしたかを返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="iss">替える iss（null ならそのまま）</param>
        /// <returns>サインインしたか</returns>
        private async Task<bool> FederateWithIssAsync(string targetKey, string iss)
        {
            using (IdPClient starter = this.Client(targetKey))
            {
                string upstream = await IdFederation.SkipIfUpstreamIsDownAsync(starter);
                Assert.True(await IdFederation.SignInUpstreamAsync(starter, upstream), "前提: 上流にサインインできること");

                //  **`IdFederation.FederateAsync` と同じ手順で始める**（戻りの前に、応答を書き換えるため）。
                string authorizeUrl = await ThreatListTests.StartFederationAsync(starter, targetKey);
                HttpResponseMessage authz = await starter.GetAsync(authorizeUrl);
                string html = await authz.Content.ReadAsStringAsync();
                if (!html.Contains("name=\"code\""))
                {
                    await IdFederation.EnsureUpstreamConsentAsync(starter, authorizeUrl);
                    authz = await starter.GetAsync(authorizeUrl);
                    html = await authz.Content.ReadAsStringAsync();
                }

                Dictionary<string, string> hidden = Html.HiddenInputs(html);
                Assert.True(hidden.ContainsKey("iss"), "前提: 上流の応答に iss があること（#231）");
                if (iss != null) { hidden["iss"] = iss; }

                await starter.PostFormAsync(Html.FormAttribute(html, "action"), hidden);
                return await IdFederation.IsSignedInAsync(starter);
            }
        }

        /// <summary>ID 連携を始め、上流の認可エンドポイントの URL（下流が返したリダイレクト先）を返す</summary>
        /// <param name="starter">IdPClient（下流）</param>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>上流の認可エンドポイントの URL</returns>
        private static async Task<string> StartFederationAsync(IdPClient starter, string targetKey)
        {
            HttpResponseMessage login = await starter.GetAsync("/Account/Login");
            string loginHtml = await login.Content.ReadAsStringAsync();
            Match m = Regex.Match(loginHtml, "name=\"__RequestVerificationToken\"[^>]*value=\"(?<value>[^\"]+)\"");
            HttpResponseMessage start = await starter.PostFormAsync("/Account/Login", new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", m.Groups["value"].Value },
                { "Email", TestEnv.TestUserName(targetKey) }, { "Password", "" }, { "RememberMe", "false" },
                { "submitButtonName", "id_federation_signin" }, { "IdpKey", "" }, { "ReturnUrl", null }
            });
            Assert.NotNull(start.Headers.Location);
            return start.Headers.Location.ToString();
        }

        #endregion

        #region RT-486.4

        /// <summary>RT-486.4 ID 連携の上流への認可要求に、S256 の PKCE・nonce・state を付ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48604_ID連携の上流への要求にPKCEとnonceを付ける(string targetKey)
        {
            TestReport r = this.Report("RT-486.4",
                "ID 連携を始めると、上流の認可エンドポイントへの要求に、`code_challenge_method=S256` と `code_challenge`・`nonce`・`state` が付き、2 回始めると、どれも別の値になる",
                "**RFC 9700 §4.5 の認可コードの挿し込みを、MPAS がクライアントの役で防ぐ。**"
                + "§4.5.3.1 は PKCE（S256）を、§4.5.3.2 は `nonce` を ID トークンに結び付けて照合することを挙げ、"
                + "**値は取引ごとに変える**（§2.1.1。同じ値なら、盗んだ値で挿し込める）。"
                + "`RT-140.*` は ID 連携が成り立つことを測るが、上流へ送る要求の形は測っていなかった。"
                + "**戻りの ID トークンの `nonce` を照合することは、上流の ID トークンを作り替える足場が無く、ここでは測らない。**",
                "RFC 9700 §4.5.3.1 / RFC 9700 §4.5.3.2 / RFC 9700 §2.1.1 / RFC 7636 §4.3 / THR-RFC9700-4.5-2 / #486");

            r.Target("POST /Account/Login（submitButtonName=id_federation_signin）の応答の Location（上流の /authorize）");

            List<Dictionary<string, string>> queries = new List<Dictionary<string, string>>();
            for (int i = 1; i <= 2; i++)
            {
                using (IdPClient starter = this.Client(targetKey))
                {
                    await IdFederation.SkipIfUpstreamIsDownAsync(starter);

                    r.Step("(" + i + ") ID 連携を始め、上流への要求のクエリを読む");

                    string authorizeUrl = await ThreatListTests.StartFederationAsync(starter, targetKey);
                    Dictionary<string, string> q = new Dictionary<string, string>();
                    string query = new Uri(authorizeUrl).Query.TrimStart('?');
                    foreach (string pair in query.Split(new[] { '&' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int eq = pair.IndexOf('=');
                        string k = Uri.UnescapeDataString(eq < 0 ? pair : pair.Substring(0, eq));
                        q[k] = eq < 0 ? "" : Uri.UnescapeDataString(pair.Substring(eq + 1).Replace('+', ' '));
                    }

                    string v;
                    r.VerifyEqual("code_challenge_method は S256", "S256", q.TryGetValue("code_challenge_method", out v) ? v : "（無し）");
                    foreach (string name in new[] { "code_challenge", "nonce", "state" })
                    {
                        bool has = q.TryGetValue(name, out v) && !string.IsNullOrEmpty(v);
                        r.Verify(name + " が付く", has, "付く", has ? "付く" : "**付かない**");
                    }

                    queries.Add(q);
                }
            }

            r.Step("(3) 2 回の要求で、code_challenge・nonce・state が別の値になる");

            foreach (string name in new[] { "code_challenge", "nonce", "state" })
            {
                string a, b;
                queries[0].TryGetValue(name, out a);
                queries[1].TryGetValue(name, out b);
                r.Verify(name + " は取引ごとに変わる", !string.IsNullOrEmpty(a) && a != b,
                    "変わる", a != b ? "変わる" : "**同じ値**（" + a + "）");
            }
        }

        #endregion

        #region RT-486.5

        /// <summary>base64url（パディング無し）</summary>
        /// <param name="bytes">バイト列</param>
        /// <returns>文字列</returns>
        private static string B64Url(byte[] bytes)
        {
            return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        /// <summary>ヘッダとペイロードを JSON にして、署名の入力（ヘッダ.ペイロード）を作る</summary>
        /// <param name="header">ヘッダ</param>
        /// <param name="payload">ペイロード</param>
        /// <returns>署名の入力</returns>
        private static string SigningInputOf(Dictionary<string, object> header, Dictionary<string, object> payload)
        {
            return ThreatListTests.B64Url(JsonSerializer.SerializeToUtf8Bytes(header))
                + "." + ThreatListTests.B64Url(JsonSerializer.SerializeToUtf8Bytes(payload));
        }

        /// <summary>RT-486.5 client_assertion を、ヘッダの鍵・HS256 で確かめない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48605_client_assertionをヘッダの鍵やHS256で確かめない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-486.5",
                    "**登録に無い鍵**（ヘッダの `jwk` に入れた鍵、`jku`・`x5u` の指す鍵）で署名した `client_assertion`、`kid` に SQL の形の値を入れた `client_assertion`、"
                    + "`alg=none`・HS256（任意の秘密）で署名した `client_assertion` は、`invalid_client` で断る。登録の鍵で署名すれば通る",
                    "**RFC 8725 §2.1・§3.1 は、ヘッダの `alg` を信じて、登録と違う方式（`none`・HS256 など）で確かめる攻撃を挙げ、受ける方式を受け手が決めることを求める**（MUST）。"
                    + "**§3.10 は、`kid` を引く処理への挿し込みと、`jku`・`x5u` を辿ること（SSRF）を挙げる。**"
                    + "MPAS は登録の鍵（列の `jwks` と `jwks_uri`）だけで確かめ、ヘッダの鍵の項目を使わない。"
                    + "`EX-7.3` は JWT Bearer の `alg=none` を測るが、`client_assertion` と、ヘッダの鍵・HS256 は測っていなかった。"
                    + "**攻撃者の鍵は登録の鍵と同じ種類（RSA・PS256）にする**（種類が違うだけで断られる形にしない）。SQL の形の `kid` は、署名も合わないので、断ることと 500 にならないことだけを測る。"
                    + "(2) の対照（登録の鍵で署名すれば通る）が無いと、どの `client_assertion` も断る状態と区別できない。",
                    "RFC 8725 §2.1 / RFC 8725 §3.1 / RFC 8725 §3.10 / RFC 7523 §3 / THR-RFC8725-2.1-1 / THR-RFC8725-2.9-1 / #486");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();
                long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

                r.Target("POST /revoke（client_name=" + KnownClients.TestClient_24 + "。normal。private_key_jwt。登録の鍵は RSA）");

                Func<Dictionary<string, object>> claims = () => new Dictionary<string, object>()
                {
                    { "iss", reg.ClientId }, { "sub", reg.ClientId }, { "aud", issuer },
                    { "iat", now }, { "exp", now + 300 }, { "jti", Guid.NewGuid().ToString("N") }
                };

                r.Step("(1) その場で作った RSA の鍵（登録の鍵と同じ種類で、登録に無い）で PS256 の署名をし、ヘッダに鍵の項目を入れて /revoke を呼ぶ");

                using (RSA attacker = RSA.Create(2048))
                {
                    RSAParameters p = attacker.ExportParameters(false);
                    Dictionary<string, object> jwk = new Dictionary<string, object>()
                    {
                        { "kty", "RSA" }, { "n", ThreatListTests.B64Url(p.Modulus) }, { "e", ThreatListTests.B64Url(p.Exponent) }
                    };

                    Dictionary<string, object>[] headers = new Dictionary<string, object>[]
                    {
                        new Dictionary<string, object>() { { "alg", "PS256" }, { "typ", "JWT" }, { "jwk", jwk } },
                        new Dictionary<string, object>() { { "alg", "PS256" }, { "typ", "JWT" }, { "jku", "https://evil.example/jwks" } },
                        new Dictionary<string, object>() { { "alg", "PS256" }, { "typ", "JWT" }, { "x5u", "https://evil.example/cert.pem" } },
                        new Dictionary<string, object>() { { "alg", "PS256" }, { "typ", "JWT" }, { "kid", "' OR '1'='1" } },
                    };
                    string[] names = new string[] { "jwk", "jku", "x5u", "kid（SQL の形）" };

                    for (int i = 0; i < headers.Length; i++)
                    {
                        string input = ThreatListTests.SigningInputOf(headers[i], claims());
                        string jwt = input + "." + ThreatListTests.B64Url(attacker.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
                        JsonResponse res = await ClientAssertionReplayTests.RevokeAsync(client, jwt);

                        r.VerifyEqual("ヘッダの " + names[i] + "：HTTP 401 ＋ invalid_client", "401 invalid_client",
                            (int)res.StatusCode + " " + (res.Error ?? "（無し）"));
                    }
                }

                r.Step("(1') alg=none（署名なし）で /revoke を呼ぶ");

                string noneJwt = ThreatListTests.SigningInputOf(
                    new Dictionary<string, object>() { { "alg", "none" }, { "typ", "JWT" } }, claims()) + ".";
                JsonResponse none = await ClientAssertionReplayTests.RevokeAsync(client, noneJwt);

                r.VerifyEqual("none：HTTP 401 ＋ invalid_client", "401 invalid_client",
                    (int)none.StatusCode + " " + (none.Error ?? "（無し）"));

                r.Step("(1'') HS256（任意の秘密）で署名して /revoke を呼ぶ");

                string hsInput = ThreatListTests.SigningInputOf(
                    new Dictionary<string, object>() { { "alg", "HS256" }, { "typ", "JWT" } }, claims());
                using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes("secret")))
                {
                    string hs = hsInput + "." + ThreatListTests.B64Url(hmac.ComputeHash(Encoding.ASCII.GetBytes(hsInput)));
                    JsonResponse res = await ClientAssertionReplayTests.RevokeAsync(client, hs);

                    r.VerifyEqual("HS256：HTTP 401 ＋ invalid_client", "401 invalid_client",
                        (int)res.StatusCode + " " + (res.Error ?? "（無し）"));
                }

                r.Step("(2)（対照）登録の鍵で署名した client_assertion で /revoke を呼ぶと、通る");

                JsonResponse ok = await ClientAssertionReplayTests.RevokeAsync(client,
                    ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, Guid.NewGuid().ToString("N")));

                r.VerifyEqual("登録の鍵：HTTP 200", "200", ((int)ok.StatusCode).ToString());
            }
        }

        #endregion

        #region RT-486.6

        /// <summary>RT-486.6 /userinfo は、ID トークンをアクセス トークンとして受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48606_userinfoはIDトークンを受けない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-486.6",
                    "`/userinfo` に、同じ認可で出した ID トークンを `Authorization: Bearer` で送ると 401。アクセス トークンなら通る",
                    "**RFC 8725 §2.8・§3.12 は、同じ発行者が出す種類の違う JWT を、別の種類として受けないことを求める**（MUST）。"
                    + "MPAS のアクセス トークンと ID トークンは、同じ鍵で署名し、`iss`・`aud`（client_id）・`sub` も同じなので、見分けるのはヘッダの `typ`（`at+jwt`。RFC 9068 §2.1）だけである。"
                    + "**逆向き（アクセス トークンを `id_token_hint` にする）は `RT-476.1` が測る。**"
                    + "(2) の対照（アクセス トークンなら通る）が無いと、どのトークンも通らない状態と区別できない。",
                    "RFC 8725 §2.8 / RFC 8725 §3.12 / RFC 9068 §4 / THR-RFC8725-2.8-2 / #486");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample, "openid email");

                Assert.False(string.IsNullOrEmpty(token.IdToken), "前提: ID トークンが返ること");

                r.Target("GET /userinfo（" + KnownClients.MvcSample + " の認可コード フローで得た ID トークンとアクセス トークン）");

                r.Step("(1) ID トークンを Authorization: Bearer で送る");

                JsonResponse withIdToken = await client.UserInfoAsync(token.IdToken);

                r.VerifyEqual("ID トークンは 401", "401", ((int)withIdToken.StatusCode).ToString());

                r.Step("(2)（対照）アクセス トークンを送ると、通る");

                JsonResponse withAccessToken = await client.UserInfoAsync(token.AccessToken);

                r.VerifyEqual("アクセス トークンは 200", "200", ((int)withAccessToken.StatusCode).ToString());
            }
        }

        #endregion
    }
}
