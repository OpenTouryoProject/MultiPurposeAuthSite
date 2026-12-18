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
//* クラス名        ：HttpRedirectUriTests
//* クラス日本語名  ：RT-478 FAPI の登録と Implicit の応答で、http の redirect_uri を断る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/06  玄人 幸道         新規（#478）
//*  2026/12/17  玄人 幸道         ループバックの IP の redirect_uri を、ポートを問わずに受ける RT-545.1 を足した（RFC 8252 §7.3。#545）
//*  2026/12/17  玄人 幸道         認可コード・Hybrid も、ループバックでない http を断る RT-546.1 を足し、RT-478.3 から断らない側の 2 つを外した（RFC 9700 §2.6。#546）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-478 FAPI の登録と Implicit の応答で、http の redirect_uri を断る（#478）。
    /// </summary>
    /// <remarks>
    /// **登録では絞らず、認可のとき（PAR と /authorize が共通で通る redirect_uri の確かめ）に断る**（#478 で決めた）。
    /// **断るときは `redirect_uri` を信用できないので、RP へ返さずにエラー画面にする。**
    /// **以前は、登録との完全一致だけを見ていた。**
    ///
    /// | | 登録 | 測ること | 原典 |
    /// |---|---|---|---|
    /// | `RT-478.1` | fapi2（TestClient_52） | ループバックでない http は断り、ループバックの http は断らない | FAPI 2.0 SP §5.3.2.2 |
    /// | `RT-478.2` | fapi1（TestClient_53） | ループバックの http も断る | FAPI 1.0 Baseline §5.2.2 の 20 |
    /// | `RT-478.3` | normal（TestClient_54） | Implicit はループバックでない http を断る。ループバックの Implicit は断らない | OIDC Core 1.0 §3.2.2.1 |
    /// | `RT-545.1` | normal（TestClient_54） | ループバックの IP（127.0.0.1・[::1]）の http は、ポートを問わずに受ける。localhost とパス違いは受けない | RFC 8252 §7.3・RFC 9700 §2.1 |
    /// | `RT-546.1` | normal（TestClient_54） | 認可コード・Hybrid も、ループバックでない http を断る。ループバックの認可コードは断らない | RFC 9700 §2.6 |
    ///
    /// **#478 では、normal の認可コード・Hybrid は http を断らなかった**（OIDC Core 1.0 §3.1.2.1 は https を SHOULD とするだけ）。
    /// **RFC 9700 §2.6 は登録種別・経路によらず禁じるので、#546 で広げた**（`RT-478.3` が確かめていた「断らない」の 2 つは、`RT-546.1` で逆の向きに測る）。
    /// </remarks>
    public class HttpRedirectUriTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public HttpRedirectUriTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-478.1 fapi2 の登録は、ループバックでない http の redirect_uri を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47801_fapi2はループバックでないhttpのredirect_uriを断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_52);

                TestReport r = this.Report("RT-478.1",
                    "fapi2 の登録は、**ループバックでない http** の `redirect_uri` に応答しない（エラー画面）。**ループバックの http** は断らない",
                    "**認可サーバは、暗号化しない接続で認可の応答を送らない。http の redirect URI は、ループバックを使うネイティブ アプリのほかは許さない**（FAPI 2.0 Security Profile §5.3.2.2 の shall not）。"
                    + "**以前は、登録との完全一致だけを見ていた**ので、http の `redirect_uri` へエラー・認可コードを返していた。",
                    "FAPI 2.0 Security Profile §5.3.2.2 / #478");

                r.Target("GET /authorize（client_name=" + KnownClients.TestClient_52 + "（fapi2）。redirect_uri は登録した http の 2 件）");

                r.Step("(1) ループバックでない http（" + KnownClients.HttpRedirectUri478 + "）");

                AuthZResponse denied = await client.AuthorizeAsync(HttpRedirectUriTests.Parameters(reg, "code", KnownClients.HttpRedirectUri478, "state-rt47801"));

                HttpRedirectUriTests.VerifyErrorScreen(r, denied, KnownClients.HttpRedirectUri478);

                r.Step("(2) ループバックの http（" + KnownClients.LoopbackRedirectUri478 + "）");

                AuthZResponse allowed = await client.AuthorizeAsync(HttpRedirectUriTests.Parameters(reg, "code", KnownClients.LoopbackRedirectUri478, "state-rt47801"));

                //  **fapi2 は PKCE・PAR などを求める**ので、それを付けないこの要求は、redirect_uri の確かめの**後**の確かめで断られる。
                //    **そのエラーを、ループバックの redirect_uri へ返す**（＝ redirect_uri の確かめは通った）ことと、
                //    **断った理由が http のスキームではない**ことを見る。
                string allowedDescription = allowed.Get("error_description") ?? "";

                r.Verify("**ループバックの http は、redirect_uri の確かめを通る**（後の確かめのエラーを、その redirect_uri へ返す。理由は http のスキームではない）",
                    allowed.NeedsConsent
                    || ((allowed.Location ?? "").StartsWith(KnownClients.LoopbackRedirectUri478, StringComparison.Ordinal)
                        && allowedDescription.IndexOf("http scheme", StringComparison.Ordinal) < 0),
                    "ループバックの redirect_uri へ、http のスキーム以外の理由で返す / 同意の画面", allowed.ToString());

                r.Observe("ループバックの http のときの応答",
                    "error=" + (allowed.Get("error") ?? "-") + " / error_description=" + allowedDescription,
                    "**PKCE・PAR を付けない fapi2 の要求は、後の確かめ（PKCE・PAR など）で断られる**（後の確かめの理由なので、観測として残す）。");

                r.Done();
            }
        }

        /// <summary>RT-478.2 fapi1 の登録は、ループバックの http の redirect_uri も断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47802_fapi1はループバックのhttpのredirect_uriも断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_53);

                TestReport r = this.Report("RT-478.2",
                    "fapi1 の登録は、**ループバックの http** の `redirect_uri` にも応答しない（エラー画面）",
                    "**認可サーバは、redirect URI に https を求める**（FAPI 1.0 Baseline §5.2.2 の 20。Advanced §5.2.2 が引き継ぐ）。"
                    + "**ループバックの例外は無い**（FAPI 1.0 Baseline §7.5 は、ネイティブ アプリのループバックの redirect も許さない）。",
                    "FAPI 1.0 Baseline §5.2.2 / #478");

                r.Target("GET /authorize（client_name=" + KnownClients.TestClient_53 + "（fapi1）。redirect_uri=" + KnownClients.LoopbackRedirectUri478 + "）");

                r.Step("(1) ループバックの http（" + KnownClients.LoopbackRedirectUri478 + "）");

                AuthZResponse denied = await client.AuthorizeAsync(HttpRedirectUriTests.Parameters(reg, "code", KnownClients.LoopbackRedirectUri478, "state-rt47802"));

                HttpRedirectUriTests.VerifyErrorScreen(r, denied, KnownClients.LoopbackRedirectUri478);

                r.Done();
            }
        }

        /// <summary>RT-478.3 Implicit の応答は、ループバックでない http の redirect_uri を断る（ループバックの http は断らない）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47803_Implicitはループバックでないhttpのredirect_uriを断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_54);

                TestReport r = this.Report("RT-478.3",
                    "Implicit（`response_type=id_token`）は、**ループバックでない http** の `redirect_uri` に応答しない（エラー画面）。"
                    + "**ループバックの http の Implicit** は断らない",
                    "**Implicit の Redirection URI は、ネイティブ アプリのループバック（localhost・127.0.0.1・[::1]）のほか、http を使ってはならない**（OIDC Core 1.0 §3.2.2.1 の MUST NOT）。"
                    + "**認可コード・Hybrid は `RT-546.1`**（#546）。",
                    "OIDC Core 1.0 §3.2.2.1 / #478");

                r.Target("GET /authorize（client_name=" + KnownClients.TestClient_54 + "（normal）。redirect_uri は登録した http の 2 件）");

                r.Step("(1) Implicit ＋ ループバックでない http（" + KnownClients.HttpRedirectUri478 + "）");

                AuthZResponse denied = await client.AuthorizeAsync(HttpRedirectUriTests.Parameters(reg, "id_token", KnownClients.HttpRedirectUri478, "state-rt47803"));

                HttpRedirectUriTests.VerifyErrorScreen(r, denied, KnownClients.HttpRedirectUri478);

                foreach (string[] c in new[]
                {
                    new[] { "Implicit ＋ ループバックの http", "id_token", KnownClients.LoopbackRedirectUri478 }
                })
                {
                    r.Step(c[0] + "（response_type=" + c[1] + "）");

                    AuthZResponse authz = await client.AuthorizeAndGrantAsync(HttpRedirectUriTests.Parameters(reg, c[1], c[2], "state-rt47803"));

                    r.Verify(c[0] + "：**登録した redirect_uri へ応答する**（断らない）",
                        (authz.Location ?? "").StartsWith(c[2], StringComparison.Ordinal) && string.IsNullOrEmpty(authz.Get("error")),
                        c[2] + " へ、エラー無しで", authz.ToString());
                }

                r.Done();
            }
        }

        /// <summary>RT-546.1 認可コード・Hybrid も、ループバックでない http の redirect_uri を断る（ループバックの http は断らない）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT54601_認可コードとHybridもループバックでないhttpのredirect_uriを断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_54);

                TestReport r = this.Report("RT-546.1",
                    "fapi1・fapi2 でない登録（normal）でも、認可コード（`code`）・Hybrid（`code id_token`）の要求は、**ループバックでない http** の `redirect_uri` に応答しない（エラー画面）。"
                    + "**ループバックの http の認可コード**は断らない",
                    "**認可応答を暗号化しない接続で送らない。ループバックを使うネイティブ クライアント（RFC 8252 §7.3）のほかは、http の redirect URI を許さない**（RFC 9700 §2.6 の MUST NOT）。"
                    + "**以前は、fapi1・fapi2 と Implicit だけを断り（#478）、normal の認可コード・Hybrid は、ループバックでない http に認可コードを返していた**（#546）。",
                    "RFC 9700 §2.6 / #546");

                r.Target("GET /authorize（client_name=" + KnownClients.TestClient_54 + "（normal）。redirect_uri は登録した http の 2 件）");

                //  **redirect_uri を確かめる前に断る要求**（知らない値を含む response_type。`code` を含むので、Implicit ではなく Hybrid として照合し直す）は、**エラーの返し先を、登録と照合し直して決める**
                //  （`ResolveErrorRedirectUri`）。**そこでも、ループバックでない http へエラーを返さない。**
                r.Step("知らない値を含む response_type（code unknown_type）＋ ループバックでない http：エラーの返し先を決め直す経路");

                AuthZResponse unknown = await client.AuthorizeAsync(HttpRedirectUriTests.Parameters(reg, "code unknown_type", KnownClients.HttpRedirectUri478, "state-rt54601"));

                r.Verify("**その redirect_uri へエラーを返さない**（Location が無い・別の宛先）",
                    !(unknown.Location ?? "").StartsWith(KnownClients.HttpRedirectUri478, StringComparison.Ordinal),
                    KnownClients.HttpRedirectUri478 + " へ送らない", unknown.Location ?? "（Location 無し）");

                r.Verify("エラー画面になる",
                    unknown.Where == ParameterLocation.None && (unknown.Body ?? "").Contains("text-danger"),
                    "エラー画面", unknown.Where == ParameterLocation.None ? Html.Describe(unknown.Body) : "**" + unknown.ToString() + "**");

                foreach (string[] c in new[]
                {
                    new[] { "認可コード ＋ ループバックでない http", "code" },
                    new[] { "Hybrid ＋ ループバックでない http", "code id_token" }
                })
                {
                    r.Step(c[0] + "（response_type=" + c[1] + "。" + KnownClients.HttpRedirectUri478 + "）");

                    AuthZResponse denied = await client.AuthorizeAsync(HttpRedirectUriTests.Parameters(reg, c[1], KnownClients.HttpRedirectUri478, "state-rt54601"));

                    HttpRedirectUriTests.VerifyErrorScreen(r, denied, KnownClients.HttpRedirectUri478);
                }

                r.Step("認可コード ＋ ループバックの http（" + KnownClients.LoopbackRedirectUri478 + "）");

                AuthZResponse authz = await client.AuthorizeAndGrantAsync(HttpRedirectUriTests.Parameters(reg, "code", KnownClients.LoopbackRedirectUri478, "state-rt54601"));

                r.Verify("認可コード ＋ ループバックの http：**登録した redirect_uri へ認可コードを返す**（断らない）",
                    (authz.Location ?? "").StartsWith(KnownClients.LoopbackRedirectUri478, StringComparison.Ordinal)
                        && string.IsNullOrEmpty(authz.Get("error")) && !string.IsNullOrEmpty(authz.Get("code")),
                    KnownClients.LoopbackRedirectUri478 + " へ、code を", authz.ToString());

                r.Done();
            }
        }

        /// <summary>RT-545.1 ループバックの IP の http の redirect_uri は、ポートを問わずに受ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT54501_ループバックのIPのredirect_uriはポートを問わずに受ける(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_54);

                TestReport r = this.Report("RT-545.1",
                    "ループバックの IP（`127.0.0.1`・`[::1]`）の http の `redirect_uri` は、**登録とポートだけが違っても（ポートが無くても）受け**、要求のポートへ認可コードを返す。"
                    + "引き換えは、要求で使った値（要求のポート）で照合する。**`localhost` のポート違いと、パス違いは受けない**",
                    "**認可サーバは、ループバックの IP の redirect URI について、要求のときに任意のポートを受けなければならない**（RFC 8252 §7.3 の MUST。RFC 9700 §2.1 が完全一致の例外として引く）。"
                    + "**`localhost` は §8.3 が NOT RECOMMENDED**なので、例外に入れない（#545 で決めた）。"
                    + "**以前は、ポートまで完全一致させ、ポートだけが違う要求をエラー画面で断っていた**（#545）。",
                    "RFC 8252 §7.3 / RFC 9700 §2.1 / #545");

                r.Target("GET /authorize・POST /token（client_name=" + KnownClients.TestClient_54
                    + "（normal）。登録は http://127.0.0.1:12347/cb・http://[::1]:12349/cb・http://localhost:12348/cb）");

                string first = null;

                foreach (string[] c in new[]
                {
                    new[] { "127.0.0.1 のポート違い", "http://127.0.0.1:50001/cb" },
                    new[] { "127.0.0.1 のポート無し", "http://127.0.0.1/cb" },
                    new[] { "[::1] のポート違い", "http://[::1]:50002/cb" }
                })
                {
                    r.Step(c[0] + "（" + c[1] + "）");

                    AuthZResponse authz = await client.AuthorizeAndGrantAsync(HttpRedirectUriTests.Parameters(reg, "code", c[1], "state-rt54501"));

                    r.Verify(c[0] + "：**要求の redirect_uri へ認可コードを返す**",
                        (authz.Location ?? "").StartsWith(c[1] + "?", StringComparison.Ordinal)
                            && string.IsNullOrEmpty(authz.Get("error")) && !string.IsNullOrEmpty(authz.Code),
                        c[1] + " へ、code を", authz.ToString());

                    if (first == null && !string.IsNullOrEmpty(authz.Code))
                    {
                        first = authz.Code;

                        r.Step("引き換え：要求で使った値（ポート 50001）では引き換えられ、登録の値（ポート 12347）では引き換えられない");

                        JsonResponse wrong = await client.TokenWithBasicAuthAsync(new Dictionary<string, string>()
                        {
                            { "grant_type", "authorization_code" },
                            { "code", authz.Code },
                            { "redirect_uri", KnownClients.LoopbackRedirectUri478 }
                        }, reg.ClientId, reg.ClientSecret);

                        r.Verify("登録の値（ポート 12347）では引き換えられない", (int)wrong.StatusCode == 400 && string.IsNullOrEmpty(wrong.AccessToken),
                            "400・アクセス トークン無し", "HTTP " + (int)wrong.StatusCode + " / " + wrong.String("error"));

                        AuthZResponse again = await client.AuthorizeAndGrantAsync(HttpRedirectUriTests.Parameters(reg, "code", c[1], "state-rt54501"));

                        JsonResponse token = await client.TokenWithBasicAuthAsync(new Dictionary<string, string>()
                        {
                            { "grant_type", "authorization_code" },
                            { "code", again.Code },
                            { "redirect_uri", c[1] }
                        }, reg.ClientId, reg.ClientSecret);

                        r.Verify("要求で使った値（ポート 50001）では引き換えられる", (int)token.StatusCode == 200 && !string.IsNullOrEmpty(token.AccessToken),
                            "200・アクセス トークン", "HTTP " + (int)token.StatusCode + " / " + token.String("error"));
                    }
                }

                foreach (string[] c in new[]
                {
                    new[] { "localhost のポート違い（localhost は例外にしない）", "http://localhost:50003/cb" },
                    new[] { "127.0.0.1 のパス違い", "http://127.0.0.1:12347/other" }
                })
                {
                    r.Step(c[0] + "（" + c[1] + "）");

                    AuthZResponse denied = await client.AuthorizeAsync(HttpRedirectUriTests.Parameters(reg, "code", c[1], "state-rt54501"));

                    r.Verify(c[0] + "：**その redirect_uri へ応答しない**", !(denied.Location ?? "").StartsWith(c[1], StringComparison.Ordinal),
                        c[1] + " へ送らない", denied.Location ?? "（Location 無し）");

                    r.Verify(c[0] + "：エラー画面になる",
                        denied.Where == ParameterLocation.None && (denied.Body ?? "").Contains("text-danger"),
                        "エラー画面", denied.Where == ParameterLocation.None ? Html.Describe(denied.Body) : "**" + denied.ToString() + "**");
                }

                r.Done();
            }
        }

        /// <summary>RP へ返さず、エラー画面になったことを確かめる</summary>
        private static void VerifyErrorScreen(TestReport r, AuthZResponse authz, string redirectUri)
        {
            r.Verify("**その redirect_uri へ応答しない**（Location が無い・別の宛先）",
                !(authz.Location ?? "").StartsWith(redirectUri, StringComparison.Ordinal),
                redirectUri + " へ送らない", authz.Location ?? "（Location 無し）");

            r.Verify("エラー画面になる",
                authz.Where == ParameterLocation.None && (authz.Body ?? "").Contains("text-danger"),
                "エラー画面", authz.Where == ParameterLocation.None ? Html.Describe(authz.Body) : "**" + authz.ToString() + "**");

            // 断った理由（スキーム）で断ったか。別の理由（PKCE など）で先に断られて「通って」いないことを確かめる
            string body = WebUtility.HtmlDecode(authz.Body ?? "");
            r.Verify("**断った理由が、redirect_uri のスキーム**",
                body.Contains("The redirect_uri must") && body.Contains(" scheme"),
                "The redirect_uri must … scheme …", Html.Describe(authz.Body));
        }

        /// <summary>認可要求のパラメタ</summary>
        private static Dictionary<string, string> Parameters(ClientRegistration reg, string responseType, string redirectUri, string state)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", responseType },
                { "client_id", reg.ClientId },
                { "redirect_uri", redirectUri },
                { "scope", "openid" },
                { "state", state },
                { "nonce", "nonce-" + state }
            };
        }
    }
}
