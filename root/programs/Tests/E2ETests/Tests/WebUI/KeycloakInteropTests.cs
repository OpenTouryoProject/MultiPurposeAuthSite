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
//* クラス名        ：KeycloakInteropTests
//* クラス日本語名  ：RT-470 他の実装（Keycloak）を ID 連携の上流・下流に入れた一巡が通る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/08  玄人 幸道         新規（#470）
//*  2026/12/10  玄人 幸道         戻りの印をヘッダを控えた後に立て、上流の MPAS のボタンはスクリプトが動いてから押す（送信が出なければ押し直す）ようにした（#509）
//*  2026/12/12  玄人 幸道         RT-470.2 の RP への code を、横取りに加えて、要求の通知からも読むようにした（Linux の Chromium で横取りされなかった。#532）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

using Microsoft.Playwright;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Container;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.WebUI</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-470 他の実装（Keycloak）を ID 連携の上流・下流に入れた一巡が通る。
    /// </summary>
    /// <remarks>
    /// **自前のテストは、同じ仕様の読み違いを共有する**ので、**他の実装を相手に一巡を回す**（#470。`ANALYSIS-IdP.testcase.md` の「受けるべき要求を断る」）。
    ///
    /// | ID | 並び | 何を測るか |
    /// |---|---|---|
    /// | `RT-470.1` | ホストの MPAS（下流。両版） → **Keycloak（上流）** | **MPAS が、他の実装の応答（id_token・SAML2 の応答）を受けられるか**。別のサイト（`127.0.0.1` の下流）からも |
    /// | `RT-470.2` | RP → **Keycloak（下流）** → 上流のコンテナ（net10.0 版） | **他の実装が、MPAS の応答を受けられるか** |
    /// | `RT-470.3` | `RT-470.1` の OIDC で、**Keycloak の署名の鍵を入れ替えた後** | **MPAS が `jwks_uri` を読み直し、新しい `kid` の id_token を受けるか** |
    ///
    /// - **Keycloak を下流にしたときの上流は、コンテナの MPAS だけ**（#470 で決めた）。**ホストの MPAS は localhost だけで待ち受ける**ので、コンテナの Keycloak から /token・/jwkcerts へ届かない
    /// - **ホストの MPAS への Keycloak の登録は、テストの中で管理画面（`/IdFederationAdmin`）から足し、終わったら消す**（構成ファイルを変えない）
    /// - **同じクラスに置き、順に流す**（`RT-470.3` がレルムの署名の鍵を入れ替えている間に、ほかのケースが古い鍵を前提にしないように）
    /// </remarks>
    public class KeycloakInteropTests : TargetTestBase
    {
        /// <summary>待つ上限（秒）</summary>
        private const int WaitSeconds = 30;

        /// <summary>管理画面で足す上流の鍵（OIDC）</summary>
        private const string OidcUpstreamKey = "kc470oidc";

        /// <summary>管理画面で足す上流の鍵（SAML2）</summary>
        private const string SamlUpstreamKey = "kc470saml";

        /// <summary>入れ替えで足す鍵の名前（RT-470.3）</summary>
        private const string RotatedKeyName = "rt470-rotated";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public KeycloakInteropTests(ITestOutputHelper output) : base(output) { }

        /// <summary>対象 × 上流との連携 × 別のサイトか</summary>
        public static IEnumerable<object[]> DownstreamCases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                foreach (string protocol in new string[] { "oidc", "saml2" })
                {
                    yield return new object[] { t[0], protocol, false };
                    yield return new object[] { t[0], protocol, true };
                }
            }
        }

        /// <summary>Keycloak を下流にしたときの、上流との連携</summary>
        public static IEnumerable<object[]> UpstreamCases()
        {
            yield return new object[] { "oidc" };
            yield return new object[] { "saml2" };
        }

        #region RT-470.1

        /// <summary>RT-470.1 MPAS（下流）が、Keycloak（上流）の応答を受けてサインインする</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="protocol">上流との連携（oidc / saml2）</param>
        /// <param name="crossSite">下流を上流と別のサイト（127.0.0.1）で開くか</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(DownstreamCases))]
        public async Task RT470_1_MPASの下流がKeycloakの上流の応答を受けてサインインする(
            string targetKey, string protocol, bool crossSite)
        {
            //  **別のサイトのケースは、127.0.0.1 の下流で回す**（`RT-457.1` と同じ。#465）。起動していなければ Skip する。
            string key = crossSite ? TestEnv.CrossSiteKey(targetKey) : targetKey;
            TargetInfo target = this.ReachableTarget(key);

            string kc = await KeycloakIdP.SkipIfDownAsync();

            TestReport r = this.Report("RT-470.1",
                "MPAS（下流）が、他の実装（Keycloak）の上流の応答（" + protocol.ToUpperInvariant() + "）を受けてサインインする（"
                + (crossSite ? "別のサイト" : "同じサイト") + "）",
                "**MPAS が RP・SP の役で、自前でない OP・IdP の応答**（id_token・UserInfo・SAML2 の応答）**を受けられるか。**"
                + "**自前の上流どうしでは、同じ仕様の読み違いを共有する**",
                protocol == "oidc"
                    ? "OIDC Core 1.0 §3.1.2.5・§3.1.3.7 / #470"
                    : "SAML Profiles §4.1.4.2・§4.1.4.3 / #470");

            r.Target(target.DisplayName + "（" + target.BaseUrl + "）← 上流 Keycloak " + kc);

            string upstreamKey = protocol == "oidc" ? KeycloakInteropTests.OidcUpstreamKey : KeycloakInteropTests.SamlUpstreamKey;

            r.Step("(1) 下流の管理画面（/IdFederationAdmin）で、Keycloak を上流に足す（" + protocol + "）");

            //  **127.0.0.1 の下流は、localhost の下流と別のプロセス**（ストアも別）なので、**測る下流そのものに足す。**
            using (IdPClient admin = this.Client(key))
            {
                await KeycloakInteropTests.RegisterKeycloakAsync(admin, upstreamKey, protocol);

                try
                {
                    using (WebUi.Session session = await WebUi.OpenAsync())
                    {
                        r.Observe("使っているブラウザ", session.Channel);

                        Outcome o = await KeycloakInteropTests.SignInViaKeycloakAsync(session, target, key, upstreamKey, kc, r, "(2)");

                        KeycloakInteropTests.VerifyOutcome(r, o, target, kc, crossSite);
                    }
                }
                finally
                {
                    await IdFederationAdmin.DeleteAsync(admin, upstreamKey);
                }
            }

            r.Done();
        }

        #endregion

        #region RT-470.2

        /// <summary>RT-470.2 Keycloak（下流）が、MPAS（上流）の応答を受けて RP へ認可コードを返す</summary>
        /// <param name="protocol">上流との連携（oidc / saml2）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(UpstreamCases))]
        public async Task RT470_2_Keycloakの下流がMPASの上流の応答を受けてRPへ返す(string protocol)
        {
            string kc = await KeycloakIdP.SkipIfDownAsync();

            using (IdPClient up = ContainerTargets.Client(ContainerTargets.UpstreamKey))
            {
                string upOrigin = new Uri(up.Target.BaseUrl).GetLeftPart(UriPartial.Authority);
                string alias = protocol == "oidc" ? KeycloakIdP.OidcAlias : KeycloakIdP.SamlAlias;

                TestReport r = this.Report("RT-470.2",
                    "他の実装（Keycloak）の下流が、MPAS の上流の応答（" + protocol.ToUpperInvariant() + "）を受けて、RP へ認可コードを返す",
                    "**MPAS が OP・IdP の役で出す応答**（id_token・UserInfo・SAML2 の応答と、その署名）**を、自前でない RP・SP が受けられるか**",
                    protocol == "oidc"
                        ? "OIDC Core 1.0 §3.1.2.5・§3.1.3.7・§5.3.2 / #470"
                        : "SAML Profiles §4.1.4.2・§4.1.4.5 / #470");

                r.Target("RP → Keycloak（" + kc + "。IdP の別名 " + alias + "）→ 上流コンテナ（" + upOrigin + "）");

                const string State = "rt470-state";
                const string Nonce = "rt470-nonce";

                string authorize = KeycloakIdP.Issuer + "/protocol/openid-connect/auth?" + IdPClient.BuildQuery(new Dictionary<string, string>()
                {
                    { "response_type", "code" },
                    { "client_id", KeycloakIdP.RpClientId },
                    { "scope", "openid email" },
                    { "state", State },
                    { "nonce", Nonce },
                    { "redirect_uri", KeycloakIdP.RpRedirectUri },
                    //  **Keycloak の画面で上流を選ばず、直に上流へ送る**
                    { "kc_idp_hint", alias }
                });

                using (WebUi.Session session = await WebUi.OpenAsync())
                await using (IBrowserContext context = await session.NewContextAsync())
                {
                    r.Observe("使っているブラウザ", session.Channel);

                    string codeUrl = null;
                    string rpOrigin = new Uri(KeycloakIdP.RpRedirectUri).GetLeftPart(UriPartial.Authority);

                    //  **RP へ code が返ったことは、要求が出たことの通知（Request）で読む。**
                    //  Linux の CI の Chromium では、Keycloak からのリダイレクトの先が横取り（RouteAsync）されず、
                    //  名前を解決できずに終わった（ERR_NAME_NOT_RESOLVED）。要求の通知は、横取りや名前の解決によらず出る（#532）。
                    void CaptureCode(string url)
                    {
                        if (codeUrl == null && url.StartsWith(rpOrigin + "/") && url.Contains("code="))
                        {
                            codeUrl = url;
                        }
                    }

                    context.Request += (_, request) => CaptureCode(request.Url);

                    await context.RouteAsync(rpOrigin + "/**", async route =>
                    {
                        CaptureCode(route.Request.Url);

                        await route.FulfillAsync(new RouteFulfillOptions() { Status = 200, ContentType = "text/html; charset=utf-8", Body = "<html><body>rp</body></html>" });
                    });

                    IPage page = await context.NewPageAsync();
                    PageDiagnostics diag = new PageDiagnostics(page);

                    r.Step("(1) RP から Keycloak の認可エンドポイントへ送る（kc_idp_hint で上流の MPAS を指す）。MPAS のサインインの画面へ送られる");

                    await page.GotoAsync(authorize, new PageGotoOptions() { WaitUntil = WaitUntilState.Commit });
                    await KeycloakInteropTests.WaitUntilAsync(() => page.Url.StartsWith(upOrigin) && page.Url.Contains("/Account/Login"));

                    bool atUpstream = page.Url.StartsWith(upOrigin) && page.Url.Contains("/Account/Login");

                    if (!atUpstream) await diag.NoteAsync(r, page);

                    r.Verify("前提：上流の MPAS のサインインの画面へ送られた", atUpstream,
                        "送られた", atUpstream ? "送られた" : "**送られない**（" + page.Url + "）");

                    Assert.True(atUpstream, "前提: 上流の MPAS のサインインの画面へ送られること");

                    r.Step("(2) 上流の MPAS でサインインし、Keycloak へ戻る（同意の画面が出れば許可する）。Keycloak が RP へ認可コードを返す");

                    await page.Locator("#Email").WaitForAsync();
                    await page.FillAsync("#Email", TestEnv.UpstreamUserName);
                    await page.FillAsync("#Password", up.Config.Get("TestUserPWD"));
                    //  **上流の画面にはリダイレクトで移ったので、スクリプトが動いてから押す**（送信が出なければ押し直す。#509）。
                    if (await WebUi.ClickToSendAsync(page, "#normal_signin", diag, "上流の #normal_signin"))
                    {
                        r.Note("上流の #normal_signin を押しても要求が出ず、押し直した（#509）");
                    }

                    DateTime deadline = DateTime.UtcNow.AddSeconds(KeycloakInteropTests.WaitSeconds * 2);

                    while (codeUrl == null && DateTime.UtcNow < deadline)
                    {
                        try
                        {
                            if (0 < await page.Locator("input[name='submit.Grant']").CountAsync())
                            {
                                await page.ClickAsync("input[name='submit.Grant']");
                            }
                        }
                        catch (PlaywrightException)
                        {
                            //  画面の移動の最中（読み直す）。
                        }

                        await Task.Delay(200);
                    }

                    if (codeUrl == null) await diag.NoteAsync(r, page);

                    Dictionary<string, string> p = new Dictionary<string, string>();
                    IdPClient.ParseInto(codeUrl == null ? "" : new Uri(codeUrl).Query.TrimStart('?'), p);

                    r.Verify("RP の redirect_uri へ code が返る", p.ContainsKey("code") && p["code"] != "",
                        "返る", codeUrl == null ? "**返らない**（" + page.Url + "）" : "返った");

                    r.VerifyEqual("返った state が、要求の state", State, p.ContainsKey("state") ? p["state"] : "（無い）");

                    Assert.True(p.ContainsKey("code"), "前提: code が返ること");

                    r.Step("(3) RP が Keycloak で code をトークンに引き換え、id_token を読む");

                    using (JsonDocument token = await KeycloakIdP.ExchangeCodeAsync(p["code"]))
                    {
                        string idToken = null;
                        JsonElement e;

                        if (token != null && token.RootElement.TryGetProperty("id_token", out e))
                        {
                            idToken = e.GetString();
                        }

                        r.Verify("Keycloak が id_token を返す", idToken != null,
                            "返す", idToken != null ? "返した" : "**返さない**（" + (token == null ? "読めない" : token.RootElement.GetRawText()) + "）");

                        Assert.True(idToken != null, "前提: id_token が返ること");

                        JsonElement claims = Jwt.Payload(idToken);

                        r.VerifyEqual("id_token の nonce が、要求の nonce", Nonce, Jwt.String(claims, "nonce") ?? "（無い）");

                        //  **Keycloak は、上流の主体（OIDC の sub・SAML2 の NameID）から利用者名を作る**（mpas-realm.json の identityProviderMappers）。
                        //    **それが在ることで、Keycloak が MPAS の応答を受け、主体を読めたと分かる。**
                        string username = Jwt.String(claims, "preferred_username") ?? "";
                        string subject = username.StartsWith(alias + ".") ? username.Substring(alias.Length + 1) : "";

                        r.Verify("Keycloak の利用者が、上流の MPAS の主体（" + (protocol == "oidc" ? "sub" : "NameID") + "）から作られた",
                            subject != "",
                            alias + ".<主体>", subject != "" ? alias + ".<主体>" : "**違う**（" + username + "）");

                        //  **上流の利用者のメアド**（上流は接尾辞を使わない。`TestEnv.UpstreamUserName`）。
                        string upstreamEmail = TestEnv.UpstreamUserName + "@example.com";

                        if (protocol == "oidc")
                        {
                            //  **email は、上流の UserInfo から来る**（MPAS の id_token には入らない）。
                            r.VerifyEqual("id_token の email が、上流の MPAS の利用者のメアド（UserInfo から読んだ）",
                                upstreamEmail, Jwt.String(claims, "email") ?? "（無い）");
                        }
                        else
                        {
                            //  **Keycloak は利用者名を小文字にして持つ**ので、利用者名から取った NameID は小文字で比べる。
                            r.VerifyEqual("上流の MPAS の NameID が、利用者のメアド（要求した形式 emailAddress）",
                                upstreamEmail.ToLowerInvariant(), subject);
                        }
                    }
                }

                r.Done();
            }
        }

        #endregion

        #region RT-470.3

        /// <summary>RT-470.3 Keycloak（上流）が署名の鍵を入れ替えても、MPAS（下流）が新しい鍵の id_token を受ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT470_3_Keycloakの上流が鍵を入れ替えてもMPASの下流が受ける(string targetKey)
        {
            TargetInfo target = this.ReachableTarget(targetKey);
            string kc = await KeycloakIdP.SkipIfDownAsync();

            TestReport r = this.Report("RT-470.3",
                "上流（Keycloak）が署名の鍵を入れ替えた後も、MPAS（下流）が新しい鍵で署名した id_token を受ける",
                "**上流が鍵を入れ替えたら、下流は `jwks_uri` を読み直して新しい `kid` の鍵を引くか。**"
                + "**入れ替えの前に一度連携し、前の鍵を読んだ状態から測る**",
                "OIDC Core 1.0 §10.1.1 / #470");

            r.Target(target.DisplayName + "（" + target.BaseUrl + "）← 上流 Keycloak " + kc);

            using (HttpClient http = KeycloakIdP.NewHttp())
            using (IdPClient admin = this.Client(targetKey))
            {
                string token = await KeycloakIdP.AdminTokenAsync(http);

                //  **前の実行の残りを消す**（落ちて後片付けが済まなかったとき）。
                await KeycloakIdP.RemoveKeysNamedAsync(http, token, KeycloakInteropTests.RotatedKeyName);

                r.Step("(1) 下流の管理画面で、Keycloak を上流に足す（oidc）");

                await KeycloakInteropTests.RegisterKeycloakAsync(admin, KeycloakInteropTests.OidcUpstreamKey, "oidc");

                try
                {
                    using (WebUi.Session session = await WebUi.OpenAsync())
                    {
                        string before = await KeycloakIdP.ActiveRs256KidAsync(http, token);

                        Outcome first = await KeycloakInteropTests.SignInViaKeycloakAsync(
                            session, target, targetKey, KeycloakInteropTests.OidcUpstreamKey, kc, r, "(2) 入れ替えの前：");

                        r.Verify("前提：入れ替えの前に、Keycloak の上流でサインインできた（下流が前の鍵を読んだ）", first.SignedIn,
                            "できた", first.SignedIn ? "できた" : "**できない**（" + first.FinalPath + "）");

                        Assert.True(first.SignedIn, "前提: 入れ替えの前に連携できること");

                        r.Step("(3) Keycloak の管理の API で、今の鍵より優先度の高い鍵を足す（以後の署名は新しい鍵になる）");

                        await KeycloakIdP.AddRotatedKeyAsync(http, token, KeycloakInteropTests.RotatedKeyName);

                        string after = await KeycloakIdP.ActiveRs256KidAsync(http, token);

                        r.Verify("前提：Keycloak の署名の鍵（RS256 の kid）が変わった", before != null && after != null && before != after,
                            "変わった", (before != null && after != null && before != after) ? "変わった" : "**変わらない**");

                        Assert.True(before != after, "前提: 鍵が入れ替わること");

                        r.Step("(4) 取り直しの下限（1 分）が過ぎるまで待つ");

                        r.Note("**下流が上流の鍵を取り直すかどうかは、Open棟梁 の `RemoteJwkSetStore` が、前に取った時刻から 1 分の下限で決める**"
                            + "（`MinRefetchInterval`。`kid` を偽った id_token で、外から何度も取得を起こせないように。OpenTouryo#718）。"
                            + "**(2) で鍵を取ってから 1 分経たないうちは、知らない `kid` でも取り直さない**ので、待たずに送ると断られる"
                            + "（`RT-363.1`（`JwksUriTests`）と、適合性テストの `oidcc-refresh-token-rp-key-rotation` も、入れ替えの後に待つ）。");

                        await Task.Delay(TimeSpan.FromSeconds(65));

                        Outcome second = await KeycloakInteropTests.SignInViaKeycloakAsync(
                            session, target, targetKey, KeycloakInteropTests.OidcUpstreamKey, kc, r, "(5) 入れ替えの後：");

                        r.Verify("入れ替えの後も、新しい鍵で署名した id_token を受けてサインインする", second.SignedIn,
                            "サインインする", second.SignedIn ? "サインインした" : "**サインインしない**（" + second.FinalPath + "）");
                    }
                }
                finally
                {
                    //  **管理のトークンを取り直す**（Keycloak の既定の寿命は 60 秒で、(4) の待ちの間に切れる）。
                    token = await KeycloakIdP.AdminTokenAsync(http);
                    await KeycloakIdP.RemoveKeysNamedAsync(http, token, KeycloakInteropTests.RotatedKeyName);
                    await IdFederationAdmin.DeleteAsync(admin, KeycloakInteropTests.OidcUpstreamKey);
                }
            }

            r.Done();
        }

        #endregion

        #region Helper

        /// <summary>ブラウザの一巡の結果</summary>
        private sealed class Outcome
        {
            /// <summary>Keycloak のサインインの画面へ送られたか</summary>
            public bool AtKeycloak;

            /// <summary>Keycloak から下流の戻り口へ戻ったか</summary>
            public bool Returned;

            /// <summary>戻りの要求の Origin（POST のとき）</summary>
            public string ReturnOrigin;

            /// <summary>戻りの要求のメソッド</summary>
            public string ReturnMethod;

            /// <summary>下流にサインインできたか</summary>
            public bool SignedIn;

            /// <summary>下流の管理の画面に、Keycloak の利用者（利用者名かメアド）が出るか</summary>
            public bool ShowsKeycloakUser;

            /// <summary>最後の画面のパス（クエリを除く）</summary>
            public string FinalPath;
        }

        /// <summary>下流の管理画面で、Keycloak を上流に足す（前の実行の残りは消してから）</summary>
        private static async Task RegisterKeycloakAsync(IdPClient admin, string upstreamKey, string protocol)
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

            bool created = create.StatusCode == System.Net.HttpStatusCode.Found
                || create.StatusCode == System.Net.HttpStatusCode.Redirect
                || create.StatusCode == System.Net.HttpStatusCode.SeeOther;

            Assert.True(created, "前提: 管理画面で Keycloak を上流に足せること（" + (int)create.StatusCode + "）");
        }

        /// <summary>下流のサインインの画面から、Keycloak の上流でサインインし、下流へ戻る（新しいブラウザの文脈で）</summary>
        private static async Task<Outcome> SignInViaKeycloakAsync(
            WebUi.Session session, TargetInfo target, string key, string upstreamKey, string kc, TestReport r, string stepPrefix)
        {
            Outcome o = new Outcome();
            string targetOrigin = new Uri(target.BaseUrl).GetLeftPart(UriPartial.Authority);
            string returnPath = upstreamKey == KeycloakInteropTests.OidcUpstreamKey
                ? "/Account/IDFederationRedirectEndPoint" : Saml2Federation.AcsActionPath;

            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                await context.RouteAsync(targetOrigin + "/**", async route =>
                {
                    IRequest req = route.Request;

                    if (new Uri(req.Url).AbsolutePath.EndsWith(returnPath, StringComparison.OrdinalIgnoreCase))
                    {
                        o.ReturnMethod = req.Method;
                        Dictionary<string, string> headers = await req.AllHeadersAsync();
                        o.ReturnOrigin = headers.ContainsKey("origin") ? headers["origin"] : "（無い）";
                        //  **印は、ヘッダを控えた後に立てる**（#509。先に立てると、`Origin` を読む前に進むことがある）。
                        o.Returned = true;
                    }

                    await route.ContinueAsync();
                });

                IPage page = await context.NewPageAsync();
                PageDiagnostics diag = new PageDiagnostics(page);

                r.Step(stepPrefix + " 下流のサインインの画面で、Keycloak の上流のボタンを押し、Keycloak でサインインする");

                await WebUi.GotoAsync(page, target.Url("/Account/Login"));
                await page.Locator("#Email").WaitForAsync();
                await page.FillAsync("#Email", TestEnv.TestUserName(key));
                diag.Mark("下流の Keycloak のボタンを押す");
                await page.ClickAsync("button[data-idp-key='" + upstreamKey + "']");

                await KeycloakInteropTests.WaitUntilAsync(() => page.Url.StartsWith(kc));

                o.AtKeycloak = page.Url.StartsWith(kc);

                if (o.AtKeycloak)
                {
                    await page.Locator("#username").WaitForAsync();
                    await page.FillAsync("#username", KeycloakIdP.UserName);
                    await page.FillAsync("#password", KeycloakIdP.UserPassword);
                    diag.Mark("Keycloak の #kc-login を押す");
                    await page.ClickAsync("#kc-login");

                    await KeycloakInteropTests.WaitUntilAsync(() => o.Returned);
                    await KeycloakInteropTests.WaitUntilAsync(() => page.Url.StartsWith(targetOrigin) && !new Uri(page.Url).AbsolutePath.EndsWith(returnPath, StringComparison.OrdinalIgnoreCase));

                    try
                    {
                        await page.WaitForLoadStateAsync(LoadState.Load, new PageWaitForLoadStateOptions() { Timeout = KeycloakInteropTests.WaitSeconds * 1000 });
                    }
                    catch (TimeoutException)
                    {
                        //  読み込みが済まなくても、下の確かめで見る。
                    }
                }

                o.FinalPath = new Uri(page.Url).GetLeftPart(UriPartial.Path);

                if (!o.Returned) await diag.NoteAsync(r, page);

                //  **サインインできたかは、保護された画面が開くかで見る**（`IdFederation.IsSignedInAsync` と同じ）。
                IResponse manage = await page.GotoAsync(target.Url("/Manage/Index"));

                o.SignedIn = manage != null && manage.Status == 200 && !page.Url.Contains("/Account/Login");

                if (o.SignedIn)
                {
                    //  **誰としてサインインしたかも見る**（上流の応答の利用者が、下流の利用者になったか）。
                    //    **画面がメアドを出すかは設定（CanEditEmail）で変わる**ので、利用者名かメアドのどちらかで見る。
                    string html = await page.ContentAsync();

                    o.ShowsKeycloakUser = html.IndexOf(KeycloakIdP.UserEmail, StringComparison.OrdinalIgnoreCase) >= 0
                        || html.IndexOf(KeycloakIdP.UserName, StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }

            return o;
        }

        /// <summary>RT-470.1 の確かめ</summary>
        private static void VerifyOutcome(TestReport r, Outcome o, TargetInfo target, string kc, bool crossSite)
        {
            r.Verify("前提：Keycloak のサインインの画面へ送られた", o.AtKeycloak,
                "送られた", o.AtKeycloak ? "送られた" : "**送られない**（" + o.FinalPath + "）");

            Assert.True(o.AtKeycloak, "前提: Keycloak のサインインの画面へ送られること");

            r.Verify("Keycloak から下流の戻り口へ戻る", o.Returned,
                "戻る", o.Returned ? "戻った（" + o.ReturnMethod + "）" : "**戻らない**（" + o.FinalPath + "）");

            bool otherSite = !string.Equals(new Uri(target.BaseUrl).Host, new Uri(kc).Host, StringComparison.OrdinalIgnoreCase);

            r.Verify("前提：下流と Keycloak のサイトの関係が、ケースのとおり（別のサイト・同じサイト）", otherSite == crossSite,
                crossSite ? "別のサイト" : "同じサイト",
                (otherSite ? "別のサイト" : "同じサイト") + "（" + new Uri(target.BaseUrl).Host + " / " + new Uri(kc).Host + "）");

            if (o.ReturnMethod == "POST")
            {
                r.Observe("戻りの POST の Origin", o.ReturnOrigin);
            }

            r.Verify("下流にサインインできた（保護された画面が開く）", o.SignedIn,
                "開く", o.SignedIn ? "開いた" : "**開かない**（戻りの後の画面 " + o.FinalPath + "）");

            r.Verify("下流の管理の画面に、Keycloak の利用者（" + KeycloakIdP.UserName + " / " + KeycloakIdP.UserEmail + "）が出る", o.ShowsKeycloakUser,
                "出る", o.ShowsKeycloakUser ? "出た" : "**出ない**");
        }

        /// <summary>条件が満たされるまで待つ</summary>
        private static async Task WaitUntilAsync(Func<bool> condition)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(KeycloakInteropTests.WaitSeconds);

            while (!condition() && DateTime.UtcNow < deadline)
            {
                await Task.Delay(200);
            }
        }

        #endregion
    }
}
