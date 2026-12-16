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
//* クラス名        ：CrossSiteEndSessionTests
//* クラス日本語名  ：RT-455 RP のサイトから POST した /end_session でも、ログアウトする
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/03  玄人 幸道         新規（#455）
//*  2026/12/03  玄人 幸道         起動していない対象は、対象を使う前に Skip するようにした（Linux で net48 版を Skip せずに落ちた。#457）
//*  2026/12/15  玄人 幸道         サインアウトするテストを、使い捨ての利用者（ThrowawayUser）で回すようにした（サインアウトが SecurityStamp を変えるため。#559）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

using Microsoft.Playwright;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.WebUI</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-455 RP のサイトから POST した `/end_session` でも、ログアウトする。
    /// </summary>
    /// <remarks>
    /// **RP のサイトからの POST には、認証 Cookie（`SameSite=Lax`）が付かない。**
    /// **以前はサインインしていないと見て、ログアウトせずに RP へ戻していた**（RP はログアウトできたと受け取り、OP のセッションが残った）。
    /// **HttpClient は `SameSite` を見ずに Cookie を送る**ので、`RT-232.3` では分からない。ブラウザで、別のサイトのページから送って測る。
    ///
    /// **net48 の認証 Cookie は `SameSite` の属性を持たず、Chrome は作られてから 2 分の間だけ、別のサイトからの POST にも付ける**（Lax+POST の例外）。
    /// 2 分を待たずに測るため、**送る前に、対象の `Lax` の Cookie を、`SameSite=Lax` を明示したものに置き換える**（値・期限・属性はそのまま）。
    /// net10.0 の認証 Cookie は、もとから `Lax` を明示している。
    /// </remarks>
    public class CrossSiteEndSessionTests : TargetTestBase
    {
        /// <summary>別のサイトのオリジン（Playwright の経路で返す。名前解決はしない）</summary>
        private const string CrossOrigin = "https://cross-site.example.test";

        /// <summary>送り直したことの印（製品の `Const.EndSessionResubmitted`）</summary>
        private const string ResubmittedMarker = "mpas_end_session_resubmitted";

        /// <summary>待つ上限（秒）</summary>
        private const int WaitSeconds = 30;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CrossSiteEndSessionTests(ITestOutputHelper output) : base(output) { }

        /// <summary>対象 × 同じサイト / 別のサイト</summary>
        public static IEnumerable<object[]> Cases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                foreach (bool crossSite in new bool[] { false, true })
                {
                    yield return new object[] { t[0], crossSite };
                }
            }
        }

        #region RT-455.1

        /// <summary>RT-455.1 RP のサイトから POST した /end_session でも、ログアウトして RP へ戻る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="crossSite">別のサイトのページから送るか</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(Cases))]
        public async Task RT455_1_RPのサイトからPOSTしたend_sessionでもログアウトする(string targetKey, bool crossSite)
        {
            // **サインアウトするので、使い捨ての利用者で回す**（サインアウトは SecurityStamp を変え、共有のテスト利用者のほかのセッションを終える。#559）。
            await using ThrowawayUser logoutUser = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_logout_");

            TargetInfo target = this.ReachableTarget(targetKey);
            string targetOrigin = new Uri(target.BaseUrl).GetLeftPart(UriPartial.Authority);

            TestReport r = this.Report("RT-455.1",
                "RP のサイトから POST した /end_session でも、ログアウトして RP へ戻る（"
                + (crossSite ? "別のサイト" : "同じサイト（対照）") + "）",
                "**RP-Initiated Logout 1.0 §2 は GET と POST の両方を MUST とする。**"
                + "**RP のサイトからの POST には、認証 Cookie（`SameSite=Lax`）が付かない**ので、"
                + "**以前はログアウトせずに RP へ戻していた**（OP のセッションが残った）。**サインインが見えなければ、同じサイトから送り直させる**",
                "RP-Initiated Logout 1.0 §2 / #455");

            string idToken;
            string registered;

            using (IdPClient c = logoutUser.Client())
            {
                idToken = await CrossSiteEndSessionTests.GetIdTokenAsync(c);
                registered = KnownClients.PostLogoutRedirectUri(c);
            }

            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                r.Observe("使っているブラウザ", session.Channel);

                r.Step("(1) ブラウザでサインインする");

                IPage page = await context.NewPageAsync();

                await WebUi.SignInAsync(page, target, logoutUser.UserName, target.Config.Get("TestUserPWD"));

                //  **Lax+POST の例外（net48）を外す**（クラスのコメント）。
                await CrossSiteEndSessionTests.MakeLaxExplicitAsync(context, target);

                IReadOnlyList<BrowserContextCookiesResult> cookies = await context.CookiesAsync(new[] { target.BaseUrl });
                string authCookie = cookies.Select(x => x.Name).FirstOrDefault(CrossSiteEndSessionTests.IsAuthCookie);

                r.Observe("認証 Cookie（名前・SameSite）", string.Join(" / ",
                    cookies.Where(x => IsAuthCookie(x.Name)).Select(x => x.Name + "=" + x.SameSite)));

                Assert.True(authCookie != null, "前提: 認証 Cookie があること");

                r.Step("(2) " + (crossSite ? "別のサイト" : "同じサイト") + "のページの自動送信フォームで、/end_session に POST する"
                    + "（id_token_hint・登録済みの post_logout_redirect_uri・state）");

                string endSessionUrl = target.Url("/end_session");
                List<string> postedCookies = new List<string>();
                List<bool> postedMarker = new List<bool>();

                await context.RouteAsync(endSessionUrl, async route =>
                {
                    if (route.Request.Method == "POST")
                    {
                        Dictionary<string, string> headers = await route.Request.AllHeadersAsync();
                        postedCookies.Add(headers.ContainsKey("cookie") ? headers["cookie"] : "");
                        postedMarker.Add((route.Request.PostData ?? "").Contains(ResubmittedMarker + "="));
                    }

                    await route.ContinueAsync();
                });

                string probeUrl = (crossSite ? CrossOrigin : targetOrigin) + "/__rt455_rp";

                await context.RouteAsync(probeUrl, async route =>
                {
                    await route.FulfillAsync(new RouteFulfillOptions()
                    {
                        Status = 200,
                        ContentType = "text/html; charset=utf-8",
                        Body = CrossSiteEndSessionTests.AutoPost(endSessionUrl, new Dictionary<string, string>()
                        {
                            { "id_token_hint", idToken },
                            { "post_logout_redirect_uri", registered },
                            { "state", "rt455-state" }
                        })
                    });
                });

                await page.GotoAsync(probeUrl, new PageGotoOptions() { WaitUntil = WaitUntilState.Commit });

                await CrossSiteEndSessionTests.WaitUntilAsync(() => page.Url.StartsWith(registered, StringComparison.OrdinalIgnoreCase));

                r.Observe("/end_session への POST の数（送り直しを含む）", postedCookies.Count.ToString());

                if (crossSite)
                {
                    //  **別のサイトからの最初の POST に、認証 Cookie が付かないこと**（付けば、直す前の形を測れていない）。
                    bool firstWithout = 0 < postedCookies.Count && !CrossSiteEndSessionTests.HasCookie(postedCookies[0], authCookie);

                    r.Verify("前提：別のサイトからの最初の POST に、認証 Cookie が付かない", firstWithout,
                        "付かない", postedCookies.Count == 0 ? "**POST が無い**" : (firstWithout ? "付かない" : "**付いた**（測れていない）"));

                    Assert.True(firstWithout, "前提: 別のサイトからの最初の POST に認証 Cookie が付かないこと");

                    bool resubmitted = 2 <= postedCookies.Count && postedMarker[1]
                        && CrossSiteEndSessionTests.HasCookie(postedCookies[1], authCookie);

                    r.Verify("同じサイトから送り直し、そこには認証 Cookie が付く", resubmitted,
                        "送り直した", resubmitted ? "送り直した" : "**送り直していない**（POST " + postedCookies.Count + " 回）");
                }

                Dictionary<string, string> query = new Dictionary<string, string>();
                int q = page.Url.IndexOf('?');

                if (0 <= q)
                {
                    IdPClient.ParseInto(page.Url.Substring(q + 1), query);
                }

                bool returned = page.Url.StartsWith(registered, StringComparison.OrdinalIgnoreCase);

                r.Verify("登録された戻り先へ戻る", returned,
                    "戻る", returned ? "戻った" : "**" + page.Url + "**");

                r.VerifyEqual("state をそのまま返す", "rt455-state",
                    query.ContainsKey("state") ? query["state"] : "なし");

                r.Step("(3) 続けて、サインインが要る画面を開く");

                await WebUi.GotoAsync(page, target.Url("/Manage/Index"));

                bool signedOut = page.Url.Contains("/Account/Login");

                r.Verify("OP のセッションが終わっている（サインインの画面へ送られる）", signedOut,
                    "終わっている", signedOut ? "終わっている" : "**サインインしたまま**（" + page.Url + "）");

                r.Done();
            }
        }

        #endregion

        #region RT-455.2

        /// <summary>RT-455.2 サインインが見えない POST の /end_session は、受けた値と印を詰めて送り直させる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT455_2_サインインが見えないPOSTは同じサイトから送り直させる(string targetKey)
        {
            // **サインアウトするので、使い捨ての利用者で回す**（サインアウトは SecurityStamp を変え、共有のテスト利用者のほかのセッションを終える。#559）。
            await using ThrowawayUser logoutUser = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_logout_");

            using (IdPClient c = logoutUser.Client())
            using (IdPClient rp = logoutUser.Client())
            {
                TestReport r = this.Report("RT-455.2",
                    "サインインが見えない POST の /end_session は、受けた値と印を詰めた自動送信のページで送り直させ、送り直した要求は従来どおり処理する",
                    "**送り直しのページは、受けた値をそのまま、自分の口へ送る**（判定は送り直した要求で行う）。"
                    + "**印がある要求は送り直さない**（循環しない。本当に未サインインなら、従来どおり戻り先へ戻す。§4 : サインインしていなくてもエラーではない）",
                    "RP-Initiated Logout 1.0 §2・§4 / #455");

                string idToken = await CrossSiteEndSessionTests.GetIdTokenAsync(c);
                string registered = KnownClients.PostLogoutRedirectUri(c);

                Dictionary<string, string> sent = new Dictionary<string, string>()
                {
                    { "id_token_hint", idToken },
                    { "post_logout_redirect_uri", registered },
                    { "state", "rt455-state&x=<1>" }
                };

                r.Target("POST /end_session（サインインしていないクライアント）");

                r.Step("(1) サインインしていないクライアントで POST する");

                HttpResponseMessage first = await rp.PostFormAsync("/end_session", sent);
                string html = await first.Content.ReadAsStringAsync();

                r.VerifyEqual("HTTP 200（送り直しのページ）", "200", ((int)first.StatusCode).ToString());

                string action = Html.FormAttribute(html, "action") ?? "";
                Dictionary<string, string> hidden = Html.HiddenInputs(html) ?? new Dictionary<string, string>();

                bool toSelf = new Uri(new Uri(rp.Target.BaseUrl + "/"), WebUtility.HtmlDecode(action)).AbsolutePath
                    .Equals(new Uri(rp.Target.Url("/end_session")).AbsolutePath, StringComparison.OrdinalIgnoreCase);

                r.Verify("送り先が自分の /end_session", toSelf, "/end_session", action);

                foreach (KeyValuePair<string, string> kv in sent)
                {
                    r.VerifyEqual(kv.Key + " を受けたまま詰める", kv.Key == "id_token_hint" ? "（受けた値）" : kv.Value,
                        hidden.ContainsKey(kv.Key) ? (kv.Key == "id_token_hint" ? (hidden[kv.Key] == kv.Value ? "（受けた値）" : "**違う**") : hidden[kv.Key]) : "（無い）");
                }

                r.Verify("受けていない client_id は詰めない", !hidden.ContainsKey("client_id"),
                    "詰めない", hidden.ContainsKey("client_id") ? "**詰めた**" : "詰めない");

                r.Verify("送り直しの印を詰める", hidden.ContainsKey(ResubmittedMarker),
                    "詰める", hidden.ContainsKey(ResubmittedMarker) ? "詰めた" : "**無い**");

                r.Step("(2) そのフォームを送る（サインインしていないまま）");

                HttpResponseMessage second = await rp.PostFormAsync("/end_session", hidden);
                string location = (second.Headers.Location == null) ? "" : second.Headers.Location.ToString();

                r.VerifyEqual("HTTP 302（もう送り直させない）", "302", ((int)second.StatusCode).ToString());

                r.Verify("登録された戻り先へ戻す（従来どおり）", location.StartsWith(registered, StringComparison.OrdinalIgnoreCase),
                    registered, location);

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>id_token を 1 つ取る（TestClient_4 で認可コード フローを通す。RT-232 と同じ）</summary>
        private static async Task<string> GetIdTokenAsync(IdPClient client)
        {
            ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_4);

            await client.SignInAsync();

            AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                client, reg, "openid email", "state1", "nonce1", reg.RedirectUri);

            Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが取得できること（" + authz.ToString() + "）");

            JsonResponse token = await Flows.ExchangeCodeAsync(client, reg, authz.Code, reg.RedirectUri);

            Assert.False(string.IsNullOrEmpty(token.IdToken), "前提: id_token が取得できること（" + token.ToString() + "）");

            return token.IdToken;
        }

        /// <summary>認証 Cookie の名前か（net10.0 は Identity.Application、net48 は ApplicationCookie。接頭辞が付くことがある）</summary>
        private static bool IsAuthCookie(string name)
        {
            return name.Contains("Identity.Application") || name.Contains("ApplicationCookie");
        }

        /// <summary>Cookie ヘッダに、その名前の Cookie があるか</summary>
        private static bool HasCookie(string header, string name)
        {
            return (header ?? "").Split(';').Any(x => x.Split('=')[0].Trim() == name);
        }

        /// <summary>対象の `Lax` の Cookie を、`SameSite=Lax` を明示したものに置き換える（Chrome の Lax+POST の例外を外す）</summary>
        private static async Task MakeLaxExplicitAsync(IBrowserContext context, TargetInfo target)
        {
            IReadOnlyList<BrowserContextCookiesResult> cookies = await context.CookiesAsync(new[] { target.BaseUrl });

            List<Microsoft.Playwright.Cookie> replaced = cookies.Where(x => x.SameSite == SameSiteAttribute.Lax).Select(x => new Microsoft.Playwright.Cookie()
            {
                Name = x.Name,
                Value = x.Value,
                Domain = x.Domain,
                Path = x.Path,
                Expires = x.Expires,
                HttpOnly = x.HttpOnly,
                Secure = x.Secure,
                SameSite = SameSiteAttribute.Lax
            }).ToList();

            if (0 < replaced.Count)
            {
                await context.AddCookiesAsync(replaced);
            }
        }

        /// <summary>自動送信のフォーム（RP のページの代わり）</summary>
        private static string AutoPost(string action, IDictionary<string, string> fields)
        {
            StringBuilder sb = new StringBuilder();

            sb.Append("<!DOCTYPE html><html><body onload=\"document.forms[0].submit()\"><form method=\"post\" action=\"")
              .Append(WebUtility.HtmlEncode(action)).Append("\">");

            foreach (KeyValuePair<string, string> kv in fields)
            {
                sb.Append("<input type=\"hidden\" name=\"").Append(WebUtility.HtmlEncode(kv.Key))
                  .Append("\" value=\"").Append(WebUtility.HtmlEncode(kv.Value)).Append("\"/>");
            }

            sb.Append("</form></body></html>");

            return sb.ToString();
        }

        /// <summary>条件が満たされるまで待つ</summary>
        private static async Task WaitUntilAsync(Func<bool> condition)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(WaitSeconds);

            while (!condition() && DateTime.UtcNow < deadline)
            {
                await Task.Delay(200);
            }
        }

        #endregion
    }
}
