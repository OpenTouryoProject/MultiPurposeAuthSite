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
//* クラス名        ：UnreadableInputJwtTests
//* クラス日本語名  ：RT-488 署名の合う JWT の中の、型の違う値で落ちない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規（#488）
//*  2026/12/11  玄人 幸道         RT-488.14 の 70000 文字の証明で、接続を切られることも断られたとする旨を書いた（#527）
//*  2026/12/15  玄人 幸道         RT-551.1（client_assertion の iss がオブジェクト・配列）を足した（#551）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-488. **署名の合う JWT の中の、型の違う値で落ちない**（#488）。
    /// </summary>
    /// <remarks>
    /// **口 × 値の種類の表は `ANALYSIS-IdP.testcase.md` 2.4 節。**
    /// **署名を合わせる**のは、署名の確かめで先に断られると、中の値を読む処理に届かないため。
    /// 判定は `UnreadableInput`（500 にならない・リダイレクトにならない・断るならエラー応答の形）。**受けてよいかは見ない。**
    /// </remarks>
    public class UnreadableInputJwtTests : TargetTestBase
    {
        /// <summary>とても長い値の文字数（#488 の決め。本文に 1 回）</summary>
        private const int VeryLong = 70000;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UnreadableInputJwtTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-488.12 client_assertion

        /// <summary>RT-488.12 client_assertion の中の型の違う値で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48812_client_assertionの中の型の違う値で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.12",
                    "client_assertion : 署名の合う JWT の exp・iat・nbf が数でない、aud・iss・sub・jti が文字列でない、必須のクレームが無い、署名の合わない JWT の payload が JSON でない・配列、70000 文字の client_assertion で、/revoke が 500 にならない",
                    "**読めない client_assertion は、`invalid_client` で断る**（RFC 7523 §3・RFC 6749 §5.2）。"
                    + "**署名を合わせ、型の違う値を読む処理まで届かせる。**受けてよいかは見ない。",
                    "#488 / RFC 7523 §3 / RFC 6749 §5.2");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);
                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.FapiCibaClient + "（private_key_jwt・ES256）/ POST /revoke");

                r.Step("(0) 対照 : 型の合う client_assertion は、認証を通る（型の違いで断られたと読めるように）");

                JsonResponse control = await IdPClient.ToJsonResponseAsync(await client.SendRawAsync(System.Net.Http.HttpMethod.Post, "/revoke",
                    Form(reg.ClientId, client.ClientAssertion(reg.ClientId)), null));

                r.Observe("対照の状態コード", ((int)control.StatusCode).ToString() + (control.Error == null ? "" : " / error=" + control.Error),
                    "200 なら、ほかの 401 は中の値で断ったと読める");

                r.Step("(1) 署名の合う JWT の、型の違うクレーム");

                foreach (KeyValuePair<string, object> claim in new Dictionary<string, object>()
                {
                    { "exp が文字列", P("exp", "abc") },
                    { "exp がオブジェクト", P("exp", new Dictionary<string, object>() { { "a", 1 } }) },
                    { "exp が桁の大きい数", P("exp", 1e30) },
                    { "exp が負", P("exp", -1) },
                    { "iat が文字列", P("iat", "abc") },
                    { "nbf が配列", P("nbf", new object[] { 1 }) },
                    { "aud が数", P("aud", 1) },
                    { "aud がオブジェクト", P("aud", new Dictionary<string, object>() { { "a", 1 } }) },
                    { "aud が数の配列", P("aud", new object[] { 1, 2 }) },
                    { "iss が数", P("iss", 1) },
                    { "sub が配列", P("sub", new object[] { reg.ClientId }) },
                    { "jti が数", P("jti", 1) },
                    { "jti がオブジェクト", P("jti", new Dictionary<string, object>()) },
                    { "jti が無い", P("jti", null) },
                    { "exp が無い", P("exp", null) }
                })
                {
                    KeyValuePair<string, object> c = (KeyValuePair<string, object>)claim.Value;
                    await u.SendAsync(claim.Key, client.SendRawAsync(System.Net.Http.HttpMethod.Post, "/revoke",
                        Form(reg.ClientId, ClientAssertion(client, reg.ClientId, c)), null));
                }

                r.Step("(2) 署名の合わない JWT の、読めない payload と、とても長い値");

                foreach (KeyValuePair<string, string> value in new Dictionary<string, string>()
                {
                    { "payload が JSON でない", UnreadableInputScreenTests.Unsigned("not-json") },
                    { "payload が配列", UnreadableInputScreenTests.Unsigned("[1,2]") },
                    { "payload が文字列の JSON", UnreadableInputScreenTests.Unsigned("\"x\"") },
                    { "client_assertion が 70000 文字", new string('a', VeryLong) }
                })
                {
                    await u.SendAsync(value.Key, client.SendRawAsync(System.Net.Http.HttpMethod.Post, "/revoke",
                        Form(reg.ClientId, value.Value), null));
                }

                u.Report("/revoke は、client_assertion の中の読めない値で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-551.1 client_assertion の iss

        /// <summary>RT-551.1 client_assertion の iss がオブジェクト・配列でも、500 にせず invalid_client で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT55101_client_assertionのissが文字列でなければinvalid_clientで断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-551.1",
                    "**client_assertion の iss がオブジェクト・配列なら、/token・/par・/revoke・/introspect は 500 にせず、401 `invalid_client` で断る**",
                    "**以前は iss を型を見ずに文字列へ変え、オブジェクト・配列で例外になり、500 だった**（数値は文字列に変わり、401 だった）。"
                    + "**署名を合わせ、iss を読む処理まで届かせる。**",
                    "#551 / RFC 6749 §5.2 / RFC 7523 §3");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("client_name=" + KnownClients.FapiCibaClient + "（private_key_jwt・ES256）/ POST /token・/par・/revoke・/introspect");

                foreach (KeyValuePair<string, object> iss in new Dictionary<string, object>()
                {
                    { "オブジェクト", new Dictionary<string, object>() { { "x", reg.ClientId } } },
                    { "配列", new object[] { reg.ClientId } }
                })
                {
                    foreach (KeyValuePair<string, Dictionary<string, string>> endpoint in new Dictionary<string, Dictionary<string, string>>()
                    {
                        { "/token", new Dictionary<string, string>() { { "grant_type", "client_credentials" }, { "scope", "profile" } } },
                        { "/par", new Dictionary<string, string>() { { "response_type", "code" }, { "scope", "openid" }, { "redirect_uri", "https://localhost/e2e-551" } } },
                        { "/revoke", new Dictionary<string, string>() { { "token", "e2e-551-" + Guid.NewGuid().ToString("N") } } },
                        { "/introspect", new Dictionary<string, string>() { { "token", "e2e-551-" + Guid.NewGuid().ToString("N") } } }
                    })
                    {
                        r.Step("iss が" + iss.Key + "の client_assertion で " + endpoint.Key + " を呼ぶ");

                        Dictionary<string, string> form = new Dictionary<string, string>(endpoint.Value)
                        {
                            { "client_id", reg.ClientId },
                            { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                            { "client_assertion", ClientAssertion(client, reg.ClientId, new KeyValuePair<string, object>("iss", iss.Value)) }
                        };

                        JsonResponse res = await IdPClient.ToJsonResponseAsync(await client.SendRawAsync(
                            System.Net.Http.HttpMethod.Post, endpoint.Key, new System.Net.Http.FormUrlEncodedContent(form), null));

                        r.VerifyEqual(endpoint.Key + "（iss が" + iss.Key + "）は HTTP 401 ＋ invalid_client", "401 invalid_client",
                            ((int)res.StatusCode).ToString() + " " + (res.Error ?? "（無し）"));
                    }
                }

                r.Done();
            }
        }

        #endregion

        #region RT-488.13 JWT Bearer

        /// <summary>RT-488.13 JWT Bearer の assertion の中の型の違う値で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48813_JWT_Bearerのassertionの中の型の違う値で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.13",
                    "JWT Bearer（RFC 7523 §2.1）: 署名の合う assertion の exp・iat が数でない、aud・iss・sub が文字列でない、scope が配列・数、と、署名の合わない assertion の payload が JSON でない・配列で、/token が 500 にならない",
                    "**読めない assertion は、`invalid_grant` で断る**（RFC 7523 §3.1）。**署名を合わせ、型の違う値を読む処理まで届かせる。**受けてよいかは見ない。",
                    "#488 / RFC 7523 §3 / RFC 7523 §3.1");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);
                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.TestClient + "（jwk_rsa_publickey 登録済み）/ POST /token（grant_type=jwt-bearer）");

                foreach (KeyValuePair<string, object> claim in new Dictionary<string, object>()
                {
                    { "exp が文字列", P("exp", "abc") },
                    { "exp が配列", P("exp", new object[] { 1 }) },
                    { "iat がオブジェクト", P("iat", new Dictionary<string, object>()) },
                    { "aud が数", P("aud", 1) },
                    { "aud がオブジェクト", P("aud", new Dictionary<string, object>() { { "a", 1 } }) },
                    { "iss が数", P("iss", 1) },
                    { "sub が配列", P("sub", new object[] { reg.ClientId }) },
                    { "scope が配列", P("scope", new object[] { "openid" }) },
                    { "scope が数", P("scope", 1) },
                    { "jti が数", P("jti", 1) }
                })
                {
                    KeyValuePair<string, object> c = (KeyValuePair<string, object>)claim.Value;
                    string assertion = JwtBearerAssertion.Create(client, reg.ClientId,
                        new Dictionary<string, object>() { { c.Key, c.Value } });

                    await u.SendAsync(claim.Key, client.SendRawAsync(System.Net.Http.HttpMethod.Post, "/token",
                        new System.Net.Http.FormUrlEncodedContent(new Dictionary<string, string>()
                        {
                            { "grant_type", JwtBearerAssertion.GrantType },
                            { "assertion", assertion }
                        }), null));
                }

                foreach (KeyValuePair<string, string> value in new Dictionary<string, string>()
                {
                    { "payload が JSON でない", UnreadableInputScreenTests.Unsigned("not-json") },
                    { "payload が配列", UnreadableInputScreenTests.Unsigned("[1,2]") }
                })
                {
                    await u.SendAsync(value.Key, client.SendRawAsync(System.Net.Http.HttpMethod.Post, "/token",
                        new System.Net.Http.FormUrlEncodedContent(new Dictionary<string, string>()
                        {
                            { "grant_type", JwtBearerAssertion.GrantType },
                            { "assertion", value.Value }
                        }), null));
                }

                u.Report("/token は、JWT Bearer の assertion の中の読めない値で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.14 DPoP の証明

        /// <summary>RT-488.14 DPoP の証明の中の型の違う値で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48814_DPoPの証明の中の型の違う値で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.14",
                    "DPoP の証明 : 署名の合う証明の htm・htu・jti が文字列でない、iat が数でない、nonce が配列、必須のクレームが無い、署名の合わない証明の payload が JSON でない・配列、DPoP ヘッダの 2 つ、70000 文字の証明で、/token が 500 にならない",
                    "**読めない証明は、`invalid_dpop_proof` で断る**（RFC 9449 §4.3・§7.1）。**署名を合わせ、型の違う値を読む処理まで届かせる。**受けてよいかは見ない。",
                    "#488 / RFC 9449 §4.2 / RFC 9449 §4.3");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);
                UnreadableInput u = new UnreadableInput(r, client.Target);
                string htu = client.Target.Url("/token");

                r.Target("client_name=" + KnownClients.TestClient + " / POST /token（grant_type=refresh_token。発行していない値）＋ DPoP ヘッダ");

                foreach (KeyValuePair<string, object> claim in new Dictionary<string, object>()
                {
                    { "htm が数", P("htm", 1) },
                    { "htm が配列", P("htm", new object[] { "POST" }) },
                    { "htu が数", P("htu", 1) },
                    { "htu がオブジェクト", P("htu", new Dictionary<string, object>()) },
                    { "jti が数", P("jti", 1) },
                    { "iat が文字列", P("iat", "abc") },
                    { "iat が桁の大きい数", P("iat", 1e30) },
                    { "nonce が配列", P("nonce", new object[] { "x" }) },
                    { "ath が数", P("ath", 1) },
                    { "htm が無い", P("htm", null) },
                    { "iat が無い", P("iat", null) }
                })
                {
                    KeyValuePair<string, object> c = (KeyValuePair<string, object>)claim.Value;
                    Dictionary<string, object> payload = new Dictionary<string, object>()
                    {
                        { "jti", Guid.NewGuid().ToString("N") },
                        { "htm", "POST" },
                        { "htu", htu },
                        { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() }
                    };

                    if (c.Value == null)
                    {
                        payload.Remove(c.Key);
                    }
                    else
                    {
                        payload[c.Key] = c.Value;
                    }

                    await u.SendAsync(claim.Key, RefreshWithDPoPAsync(client, reg, JwsSigner.SignDPoP(client, payload)));
                }

                foreach (KeyValuePair<string, string> value in new Dictionary<string, string>()
                {
                    { "payload が JSON でない", UnreadableInputScreenTests.Unsigned("not-json") },
                    { "payload が配列", UnreadableInputScreenTests.Unsigned("[1,2]") }
                })
                {
                    await u.SendAsync(value.Key, RefreshWithDPoPAsync(client, reg, value.Value));
                }

                //  **70000 文字のヘッダは、MPAS に届く前にサーバが断る**（Kestrel は 431、IIS は HTML の 400。ヘッダの大きさの上限）。
                //    **500 にならないことだけを見る。** **送り終える前に接続を切られることもあり、それも断られたとする**（#527）。
                await u.SendAsync("証明が 70000 文字", RefreshWithDPoPAsync(client, reg, new string('a', VeryLong)), false);

                //  **DPoP ヘッダを 2 つ**（RFC 9449 §4.3 の 1 は、1 つだけであることを確かめる）。
                //    **`,` でつないだ 1 行は、同じヘッダの 2 行と同じ意味**（RFC 9110 §5.3）。
                await u.SendAsync("DPoP ヘッダを 2 つ", RefreshWithDPoPAsync(client, reg, "a.b.c, d.e.f"));

                u.Report("/token は、DPoP の証明の中の読めない値で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.15 Request Object

        /// <summary>RT-488.15 Request Object の中の型の違う値で落ちない（預ける口と、読む /authorize）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48815_Request_Objectの中の型の違う値で落ちない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-488.15",
                    "Request Object : 署名の合う Request Object の response_type・scope・redirect_uri・state・nonce・code_challenge・max_age・claims・prompt・exp が型の違う値のとき、/ros と /par が 500 にならず、預かったなら、その request_uri の /authorize も 500 にも例外のエラー画面にもならない",
                    "**読めない Request Object は、預ける口で断るか（`invalid_request_object`）、`/authorize` で RP へのエラーかエラーの画面にする**（RFC 9101 §6.3・RFC 9126 §2.3）。"
                    + "**預けた後の別の口で読む**ので、両方を測る（#377 と同じ形）。受けてよいかは見ない。",
                    "#488 / RFC 9101 §6.3 / RFC 9126 §2.3 / #377");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);
                UnreadableInput u = new UnreadableInput(r, client.Target);
                List<string> deposited = new List<string>();

                r.Target("client_name=" + KnownClients.TestClient + "（RS256 の鍵を登録済み。サインイン済み）/ POST /ros・POST /par → GET /authorize");

                foreach (KeyValuePair<string, object> claim in new Dictionary<string, object>()
                {
                    { "response_type が数", P("response_type", 1) },
                    { "response_type が配列", P("response_type", new object[] { "code" }) },
                    { "scope が配列", P("scope", new object[] { "openid" }) },
                    { "redirect_uri がオブジェクト", P("redirect_uri", new Dictionary<string, object>()) },
                    { "state が数", P("state", 1) },
                    { "nonce が配列", P("nonce", new object[] { "x" }) },
                    { "code_challenge がオブジェクト", P("code_challenge", new Dictionary<string, object>()) },
                    { "max_age が文字列", P("max_age", "abc") },
                    { "max_age が負", P("max_age", -1) },
                    { "claims が文字列", P("claims", "x") },
                    { "claims が配列", P("claims", new object[] { 1 }) },
                    { "prompt が数", P("prompt", 1) },
                    { "exp が文字列", P("exp", "abc") },
                    { "client_id が数", P("client_id", 1) }
                })
                {
                    KeyValuePair<string, object> c = (KeyValuePair<string, object>)claim.Value;
                    Dictionary<string, object> parameters = new Dictionary<string, object>()
                    {
                        { "response_type", "code" },
                        { "scope", "openid" },
                        { "redirect_uri", reg.RedirectUri },
                        { "state", "e2e-state-488" },
                        { "nonce", "e2e-nonce-488" }
                    };

                    parameters[c.Key] = c.Value;

                    string requestObject = await RequestObjectBuilder.CreateAsync(client, reg.ClientId, parameters);

                    JsonResponse ros = await client.PostTextAsync(RequestObjectBuilder.RegistrationPath, requestObject);
                    u.Add("/ros : " + claim.Key, ros);

                    JsonResponse par = await client.PostJsonWithBasicAuthAsync("/par",
                        new Dictionary<string, string>() { { "request", requestObject } }, reg.ClientId, reg.ClientSecret);
                    u.Add("/par : " + claim.Key, par);

                    foreach (KeyValuePair<string, string> requestUri in new Dictionary<string, string>()
                    {
                        { "/ros", ros.String("request_uri") },
                        { "/par", par.String("request_uri") }
                    })
                    {
                        if (string.IsNullOrEmpty(requestUri.Value))
                        {
                            continue;
                        }

                        deposited.Add(requestUri.Key + " : " + claim.Key);

                        //  **request_uri は URL エンコードしない**（RequestObjectBuilder.BuildAuthorizeUrlAsync と同じ）。
                        await u.SendScreenAsync("/authorize（" + requestUri.Key + " に預けた）: " + claim.Key,
                            client.GetAsync("/authorize?client_id=" + Uri.EscapeDataString(reg.ClientId)
                                + "&request_uri=" + requestUri.Value));
                    }
                }

                r.Observe("預かった（/authorize まで送った）もの",
                    deposited.Count == 0 ? "無い" : string.Join(" / ", deposited),
                    "預ける口で断らなかったもの。受けてよいかは見ない");

                u.Report("/ros・/par と、預けた request_uri の /authorize は、Request Object の中の読めない値で落ちない");
                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>組を作る（値は object）</summary>
        /// <param name="name">名前</param>
        /// <param name="value">値（null は「無い」）</param>
        /// <returns>組（object に包む）</returns>
        private static object P(string name, object value)
        {
            return new KeyValuePair<string, object>(name, value);
        }

        /// <summary>1 つのクレームを変えた ES256 の client_assertion</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="change">変えるクレーム（値が null なら取り除く）</param>
        /// <returns>client_assertion</returns>
        private static string ClientAssertion(IdPClient client, string clientId, KeyValuePair<string, object> change)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Dictionary<string, object> payload = new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", client.Issuer() },
                { "jti", Guid.NewGuid().ToString("N") },
                { "iat", now },
                { "exp", now + 300 }
            };

            if (change.Value == null)
            {
                payload.Remove(change.Key);
            }
            else
            {
                payload[change.Key] = change.Value;
            }

            return JwsSigner.SignES256(client, payload);
        }

        /// <summary>/revoke のフォーム（client_assertion で認証する）</summary>
        /// <param name="clientId">client_id</param>
        /// <param name="assertion">client_assertion</param>
        /// <returns>本文</returns>
        private static System.Net.Http.HttpContent Form(string clientId, string assertion)
        {
            return new System.Net.Http.FormUrlEncodedContent(new Dictionary<string, string>()
            {
                { "token", "e2e-488-" + Guid.NewGuid().ToString("N") },
                { "client_id", clientId },
                { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                { "client_assertion", assertion }
            });
        }

        /// <summary>発行していない refresh_token での更新のフォーム</summary>
        /// <param name="reg">登録</param>
        /// <returns>本文</returns>
        private static System.Net.Http.HttpContent RefreshForm(ClientRegistration reg)
        {
            return new System.Net.Http.FormUrlEncodedContent(new Dictionary<string, string>()
            {
                { "grant_type", "refresh_token" },
                { "refresh_token", "e2e-488-" + Guid.NewGuid().ToString("N") },
                { "client_id", reg.ClientId },
                { "client_secret", reg.ClientSecret }
            });
        }

        /// <summary>DPoP の証明を添えた更新</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">登録</param>
        /// <param name="proof">証明</param>
        /// <returns>応答</returns>
        private static Task<System.Net.Http.HttpResponseMessage> RefreshWithDPoPAsync(
            IdPClient client, ClientRegistration reg, string proof)
        {
            return client.SendRawAsync(System.Net.Http.HttpMethod.Post, "/token", RefreshForm(reg), null,
                new Dictionary<string, string>() { { "DPoP", proof } });
        }

        #endregion
    }
}
