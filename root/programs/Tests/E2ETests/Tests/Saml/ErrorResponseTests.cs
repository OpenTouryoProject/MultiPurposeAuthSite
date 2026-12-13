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
//* クラス名        ：ErrorResponseTests
//* クラス日本語名  ：SA-5 SAML2 の異常系
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/07  玄人 幸道         新規（#275）
//*  2026/10/07  玄人 幸道         エラー応答にAssertionを入れないことと、画面の理由を測る（#278）
//*  2026/11/17  玄人 幸道         要求を署名して送る。SA-5.4 の観点を、鍵の無い要求も断る形に直した（#400）
//*  2026/12/13  玄人 幸道         RT-539.2（IdP の役のエラーの応答の 2 段目の状態コードを、SP の役の自己テストの ACS が理由に出す。OpenTouryo#794）を足した（#539）
//**********************************************************************************

using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Saml
{
    /// <summary>
    /// SA-5. SAML2 の異常系。
    /// </summary>
    /// <remarks>
    /// **異常系の E2E が 1 件も無かった**（#275）。
    /// **OAuth 側は #245 で足してある**ので、方針を揃える。
    ///
    /// | | 期待 |
    /// |---|---|
    /// | `SA-5.1` | **ACS URL が登録値と違う** → **登録値へ `Requester`**（#276 の (1)） |
    /// | `SA-5.2` | **未登録の `Issuer`** → **エラー画面**（返す先が決まらない） |
    /// | `SA-5.3` | **壊れた `SAMLRequest`** → **エラー画面。500 にしない** |
    /// | `SA-5.4` | **鍵を登録したクライアントの、署名の無い要求** → `Requester` |
    /// | `RT-539.2` | **画面を出さずに認証できない要求**（サインイン済みで `ForceAuthn`・`IsPassive` の両方）→ `Responder`・2 段目 `NoPassive`。**SP の役の画面が 2 段目も出す**（OpenTouryo#794。#539）。**同じ要求の ACS URL が登録と違えば Requester で 2 段目なし、`IsPassive` だけなら Success で 2 段目なし** |
    ///
    /// **要求は自前で組み立てる**（`Infrastructure/Saml2`）。
    /// **自己テストのボタンは、どれも正しい値しか送らない**ので、ここは測れない。
    ///
    /// **要求は `TestClient_21` の鍵で署名して送る**（IdP は署名の無い要求を断る。#400）。
    /// **署名の無い要求が断られることは `SA-5.4`・`RT-400.1` が測る。**
    /// </remarks>
    public class ErrorResponseTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ErrorResponseTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>SA-5.1 ACS URL が登録値と違えば、登録値へエラー応答を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task SA0501_ACSURLが登録値と違えば登録値へエラー応答(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("SA-5.1",
                    "AssertionConsumerServiceURL が登録値と違えば、登録値へ Requester を返す",
                    "**要求に書かれた ACS URL をそのまま使うと、"
                    + "任意の URL へアサーションを飛ばせられる。**"
                    + "**事前登録の値と完全一致するか、省略されているときだけ通す。**"
                    + "**以前は `CreateSamlResponse` が `null` を返していたが、"
                    + "呼び出し側が `== HttpRedirect` で分岐していたため、"
                    + "`null` が POST 側に落ち、`action` も `SAMLResponse` も空の"
                    + "自動送信フォームが返っていた**（#276 の (1)）。",
                    "SAML Core 3.2.1 / Web SSO Profile 4.1.4.1 / #276");

                string id = Saml2.NewId();
                string clientId = KnownClients.SeededClientId(KnownClients.TestClient_21);

                r.Target("GET /saml2request（AssertionConsumerServiceURL を登録値と違う値にする）");

                r.Step("(1) 登録値と違う ACS URL で、要求を送る");

                string xml = Saml2.BuildAuthnRequest(
                    id, "http://" + clientId,
                    Saml2.FormatUnspecified, Saml2.BindingPost,
                    acsUrl: "https://attacker.e2e.example/acs");

                HttpResponseMessage res = await this.SendRedirectAsync(client, xml);

                r.VerifyEqual("HTTP 200（自動送信フォーム）", "200", ((int)res.StatusCode).ToString());

                string form = await res.Content.ReadAsStringAsync();
                string action = Html.FormAttribute(form, "action");
                Dictionary<string, string> hidden = Html.HiddenInputs(form);

                r.Step("(2) 返す先は、要求の値ではなく登録値である");

                r.VerifyEqual("フォームの action", KnownClients.Saml2AcsUrl, action ?? "(無し)");

                r.Verify("要求に書いた URL へは返さない",
                    action != null && !action.Contains("attacker.e2e.example"),
                    "返さない",
                    (action != null && action.Contains("attacker.e2e.example"))
                        ? "**要求の URL へ返している**" : "返していない");

                r.Step("(3) StatusCode は Requester である");

                r.Verify("SAMLResponse がある（空のフォームではない）",
                    hidden.ContainsKey("SAMLResponse")
                        && !string.IsNullOrEmpty(hidden["SAMLResponse"]),
                    "ある",
                    hidden.ContainsKey("SAMLResponse")
                        ? (string.IsNullOrEmpty(hidden["SAMLResponse"])
                            ? "**空**（#276 で直した形）" : "ある")
                        : "**無い**");

                Assert.True(hidden.ContainsKey("SAMLResponse")
                    && !string.IsNullOrEmpty(hidden["SAMLResponse"]),
                    "前提: 応答が返ること（空のフォームでないこと）");

                Saml2Response decoded = Saml2.ReadResponse(
                    Saml2.FromPostValue(hidden["SAMLResponse"]));

                r.Verify("応答を読める", decoded != null,
                    "読める", (decoded != null) ? "読めた" : "**読めない**");

                Assert.NotNull(decoded);

                r.VerifyEqual("StatusCode", Saml2.StatusRequester, decoded.StatusCode);

                r.VerifyEqual("Destination（応答の宛先）", KnownClients.Saml2AcsUrl, decoded.Destination);

                r.VerifyEqual("InResponseTo（送った要求の ID）", id, decoded.InResponseTo);

                r.Verify("エラー応答に Assertion を入れない", !decoded.HasAssertion,
                    "入れない", decoded.HasAssertion ? "**入っている**" : "入れていない");

                r.Verify("NameID を含まない（利用者を指す値を返さない）",
                    string.IsNullOrEmpty(decoded.NameId),
                    "含まない",
                    string.IsNullOrEmpty(decoded.NameId) ? "含まない" : "**含んでいる**");

                r.Note("**以前は、エラー応答にも Assertion を組み込んでいた**"
                    + "（`CreateSamlResponse` が `CreateResponse` と `CreateAssertion` を"
                    + "常に呼んでいた）。**認証が成立していないのに、認証の主張を返していた**"
                    + "（#278。SAML 2.0 Core 3.2.2 / 4.1.4.2 のとおり、"
                    + "エラー応答は `Status` だけで正当）。");

                r.Done();
            }
        }

        /// <summary>SA-5.2 未登録の Issuer には、応答せずエラー画面を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task SA0502_未登録のIssuerにはエラー画面(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("SA-5.2",
                    "未登録の Issuer には、応答せずエラー画面を返す",
                    "**応答を返す先は、事前登録の ACS URL だけ**である。"
                    + "**登録が無ければ、返す先が決まらない**ので、"
                    + "**要求に書かれた URL へは返さない**（SAML Core 3.2.1）。"
                    + "**以前は `action` が空の自動送信フォームが返っていた**（#276 の (1)）。",
                    "SAML Core 3.2.1 / #276");

                r.Target("GET /saml2request（Issuer を未登録の値にする）");

                r.Step("(1) 未登録の Issuer で、要求を送る");

                string xml = Saml2.BuildAuthnRequest(
                    Saml2.NewId(), "http://e2e0notregistered00000000000000",
                    Saml2.FormatUnspecified, Saml2.BindingPost,
                    acsUrl: "https://attacker.e2e.example/acs");

                HttpResponseMessage res = await this.SendRedirectAsync(client, xml);

                await this.VerifyErrorScreenAsync(r, res);

                r.Done();
            }
        }

        /// <summary>SA-5.3 壊れた SAMLRequest でも 500 にしない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task SA0503_壊れたSAMLRequestでも500にしない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("SA-5.3",
                    "壊れた SAMLRequest を送っても、500 にしない",
                    "**外から任意の文字列が来る口である。**"
                    + "**base64 でない・XML でない・AuthnRequest でない**ものが来ても、"
                    + "**サーバの例外を見せない。**"
                    + "**#241 と同じ観点**（JWT でない値・`iss` の無い JWT で 500 にしない）。",
                    "#241 と同じ観点 / #275");

                r.Target("GET /saml2request（SAMLRequest を壊す）");

                int n = 0;

                foreach (string broken in new string[]
                {
                    "not-base64-at-all",                                  // base64 でない
                    "YWJjZGVm",                                           // base64 だが XML でない
                    "PGhlbGxvLz4=",                                       // XML だが AuthnRequest でない
                })
                {
                    n++;
                    r.Step("(" + n + ") SAMLRequest = （壊れた値 " + n + "）");

                    HttpResponseMessage res = await client.GetAsync(
                        "/saml2request?SAMLRequest=" + System.Uri.EscapeDataString(broken));

                    await this.VerifyErrorScreenAsync(r, res);
                }

                r.Note("**net48 版は `customErrors` が例外を 302 に変える**ので、"
                    + "**500 でないことだけでは足りない**（#272 で踏んだ）。"
                    + "**エラー画面が開くことまで見る。**");

                r.Done();
            }
        }

        /// <summary>SA-5.4 鍵を登録したクライアントの、署名の無い要求を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task SA0504_鍵を登録したクライアントの署名の無い要求を断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("SA-5.4",
                    "鍵を登録したクライアントの、署名の無い要求は断る",
                    "**`jwk_rsa_publickey` を登録していれば、署名を検証する。**"
                    + "**登録していなければ、署名を確かめられないので、やはり断る**（#400。以前は「鍵がない場合は、通す」で通していた。`RT-400.1`）。"
                    + "**応答は事前登録の ACS URL にしか飛ばない**ので、断る応答も登録値へ返る。"
                    + "**登録した場合に、署名の検証が効いていること**をここで測る。",
                    "SAML Core 3.4 / Web SSO Profile / #275");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                string id = Saml2.NewId();

                r.Target("GET /saml2request（TestClient は jwk_rsa_publickey を登録している）");

                r.Step("(1) 署名を付けずに要求を送る");

                string xml = Saml2.BuildAuthnRequest(
                    id, "http://" + reg.ClientId,
                    Saml2.FormatUnspecified, Saml2.BindingPost);

                HttpResponseMessage res = await this.SendRedirectAsync(client, xml, sign: false);

                r.VerifyEqual("HTTP 200（自動送信フォーム）", "200", ((int)res.StatusCode).ToString());

                string form = await res.Content.ReadAsStringAsync();
                Dictionary<string, string> hidden = Html.HiddenInputs(form);

                r.Verify("SAMLResponse がある", hidden.ContainsKey("SAMLResponse"),
                    "ある", hidden.ContainsKey("SAMLResponse") ? "ある" : "**無い**");

                Assert.True(hidden.ContainsKey("SAMLResponse"), "前提: 応答が返ること");

                Saml2Response decoded = Saml2.ReadResponse(
                    Saml2.FromPostValue(hidden["SAMLResponse"]));

                Assert.NotNull(decoded);

                r.Step("(2) StatusCode は Requester である（署名を検証できない）");

                r.VerifyEqual("StatusCode", Saml2.StatusRequester, decoded.StatusCode);

                r.Verify("エラー応答に Assertion を入れない（#278）", !decoded.HasAssertion,
                    "入れない", decoded.HasAssertion ? "**入っている**" : "入れていない");

                r.Note("**鍵を登録していない SP の署名の無い要求も、同じく Requester で断る**（#400。`RT-400.1`）。"
                    + "**`SA-3.*` は、`TestClient_21` の鍵で署名して送るので通る。**");

                r.Step("(3) SP の画面が「エラー応答である」と出す");

                // **TestClient は redirect_uri_saml に test_self_saml を登録している**ので、
                //   **応答は自己テストの ACS へ返る。** そこまで進めて、画面の理由を読む。
                string action = Html.FormAttribute(form, "action");

                r.Verify("応答の宛先は自己テストの ACS である",
                    !string.IsNullOrEmpty(action), "ある",
                    string.IsNullOrEmpty(action) ? "**無い**" : action);

                Assert.False(string.IsNullOrEmpty(action), "前提: 自己テストの ACS へ返ること");

                HttpResponseMessage acs = await client.PostFormAsync(
                    client.ToLocalUrl(action), hidden);

                r.VerifyEqual("HTTP 200（結果の画面）", "200", ((int)acs.StatusCode).ToString());

                // **net10.0 版の Razor は非 ASCII を数値文字参照で出す**ので、戻してから判定する。
                string html = System.Net.WebUtility.HtmlDecode(
                    await acs.Content.ReadAsStringAsync());

                r.Verify("判定は ABNORMAL_END", html.Contains("ABNORMAL_END"),
                    "ABNORMAL_END",
                    html.Contains("ABNORMAL_END") ? "ABNORMAL_END" : "**NORMAL_END**");

                // **ここが上流（Open棟梁 #598）の修正が効いていることの確認でもある。**
                //   **以前は `VerifyByXPath` が Assertion を必須にしており、**
                //   **`out statusCode` も `if (verified)` の中で代入されていたので、**
                //   **Assertion の無いエラー応答は「署名または XML」と出ていた。**
                r.Verify("理由が「エラー応答である」と出る",
                    html.Contains("エラー応答である"),
                    "エラー応答である",
                    html.Contains("エラー応答である")
                        ? "出ている"
                        : (html.Contains("署名または XML")
                            ? "**「署名または XML」と出ている**（上流の修正が入っていない）"
                            : "**出ていない**"));

                r.Verify("StatusCode が画面に出る", html.Contains("Requester"),
                    "Requester", html.Contains("Requester") ? "出ている" : "**出ていない**");

                r.Note("**上流（Open棟梁 #598）で 2 つが直っている。**"
                    + "**`VerifyByXPath` が `StatusCode` を見るようになり**、"
                    + "**`VerifyResponse` の `out statusCode` が検証の前に設定される**ようになった。"
                    + "**そのため、こちら側に回避を置かずに理由を出せている。**");

                r.Done();
            }
        }

        /// <summary>RT-539.2 エラーの応答の 2 段目の状態コードを、IdP の役が書き、SP の役の画面が出す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT539_2_エラーの応答の2段目の状態コードをSPの画面が出す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-539.2",
                    "IdP の役は、画面を出さずに認証できない要求のエラーの応答に 2 段目の状態コード（NoPassive）を書き、SP の役の自己テストの ACS は、理由に 2 段目も出す",
                    "**2 段目の状態コードは、エラーの理由を細かく伝える**（任意）。**OpenTouryo#794 から、Open棟梁 の部品が書き、SP の側の検証が読む。**"
                    + "**#536 では部品が書けず、Responder だけを返していた。** "
                    + "サインイン済みの利用者に ForceAuthn と IsPassive の両方が付いた要求を送る（直に認証し直すには画面が要るので、断る。#536）。"
                    + "TestClient は ACS に自己テストの ACS を登録しているので、応答をそこへ渡して、画面の理由を読む",
                    "SAML Core 3.2.2.2 / SAML Core 3.4.1 / OpenTouryo#794 / #539");

                ClientRegistration reg = Flows.Registration(client, KnownClients.TestClient);

                r.Target("GET /saml2request（TestClient。署名して送る）→ 自己テストの ACS");

                r.Step("(1) ForceAuthn と IsPassive の両方が true の要求を、署名して送る");

                string xml = Saml2.BuildAuthnRequest(
                    Saml2.NewId(), "http://" + reg.ClientId,
                    Saml2.FormatUnspecified, Saml2.BindingPost)
                    .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest ForceAuthn=\"true\" IsPassive=\"true\" ");

                HttpResponseMessage res = await this.SendRedirectAsync(client, xml);
                string form = await res.Content.ReadAsStringAsync();
                Dictionary<string, string> hidden = Html.HiddenInputs(form);

                Assert.True(hidden.ContainsKey("SAMLResponse"), "前提: 応答が返ること");

                Saml2Response decoded = Saml2.ReadResponse(Saml2.FromPostValue(hidden["SAMLResponse"]));

                Assert.NotNull(decoded);

                r.VerifyEqual("(1) StatusCode", Saml2.StatusResponder, decoded.StatusCode);
                r.VerifyEqual("(1) 2 段目の StatusCode", Saml2.StatusNoPassive, decoded.SecondLevelStatusCode ?? "（無い）");
                r.Verify("(1) Assertion を入れない", !decoded.HasAssertion,
                    "入れない", decoded.HasAssertion ? "**入っている**" : "入れていない");

                r.Step("(2) 応答を自己テストの ACS へ渡し、画面の理由を読む");

                string action = Html.FormAttribute(form, "action");

                Assert.False(string.IsNullOrEmpty(action), "前提: 自己テストの ACS へ返ること");

                HttpResponseMessage acs = await client.PostFormAsync(client.ToLocalUrl(action), hidden);

                // **net10.0 版の Razor は非 ASCII を数値文字参照で出す**ので、戻してから判定する。
                string html = System.Net.WebUtility.HtmlDecode(await acs.Content.ReadAsStringAsync());

                r.Verify("(2) 判定は ABNORMAL_END", html.Contains("ABNORMAL_END"),
                    "ABNORMAL_END", html.Contains("ABNORMAL_END") ? "ABNORMAL_END" : "**NORMAL_END**");

                bool shown = html.Contains("エラー応答である") && html.Contains("Responder / NoPassive");

                r.Verify("(2) **理由に、最上位と 2 段目の状態コードを出す**（「Responder / NoPassive」）", shown,
                    "Responder / NoPassive",
                    shown ? "出ている" : (html.Contains("エラー応答である") ? "**2 段目が出ていない**" : "**「エラー応答である」と出ていない**"));

                //  **2 段目は、断った理由に合うときだけ書く**（#539 で決めた）。**IdP の役が状態コードを替えたら、2 段目も決め直す**（別モデルのレビュー）。
                r.Step("(3) 同じ要求で、ACS URL を登録と違う値にする（ACS URL の不一致で断る。2 段目の NoPassive は、この理由に合わない）");

                string mismatched = Saml2.BuildAuthnRequest(
                    Saml2.NewId(), "http://" + reg.ClientId,
                    Saml2.FormatUnspecified, Saml2.BindingPost, acsUrl: "https://attacker.e2e.example/acs")
                    .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest ForceAuthn=\"true\" IsPassive=\"true\" ");

                Saml2Response acsMismatch = Saml2.ReadResponse(Saml2.FromPostValue(
                    Html.HiddenInputs(await (await this.SendRedirectAsync(client, mismatched)).Content.ReadAsStringAsync())["SAMLResponse"]));

                r.VerifyEqual("(3) StatusCode", Saml2.StatusRequester, acsMismatch.StatusCode);
                r.VerifyEqual("(3) 2 段目の StatusCode（書かない）", "（無い）",
                    string.IsNullOrEmpty(acsMismatch.SecondLevelStatusCode) ? "（無い）" : acsMismatch.SecondLevelStatusCode);

                r.Step("(4) IsPassive だけの要求（サインイン済みなので、画面を出さずに応えられる）");

                string passiveOnly = Saml2.BuildAuthnRequest(
                    Saml2.NewId(), "http://" + reg.ClientId,
                    Saml2.FormatUnspecified, Saml2.BindingPost)
                    .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest IsPassive=\"true\" ");

                Saml2Response success = Saml2.ReadResponse(Saml2.FromPostValue(
                    Html.HiddenInputs(await (await this.SendRedirectAsync(client, passiveOnly)).Content.ReadAsStringAsync())["SAMLResponse"]));

                r.VerifyEqual("(4) StatusCode", Saml2.StatusSuccess, success.StatusCode);
                r.VerifyEqual("(4) 2 段目の StatusCode（Success には書かない）", "（無い）",
                    string.IsNullOrEmpty(success.SecondLevelStatusCode) ? "（無い）" : success.SecondLevelStatusCode);

                r.Done();
            }
        }

        #region 補助

        /// <summary>Redirect Binding で /saml2request に要求を送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="xml">AuthnRequest の XML</param>
        /// <param name="sign">署名するか（既定は署名する。IdP は署名の無い要求を断る。#400）</param>
        /// <returns>HttpResponseMessage</returns>
        private Task<HttpResponseMessage> SendRedirectAsync(IdPClient client, string xml, bool sign = true)
        {
            return client.GetAsync("/saml2request?" + (sign ? Saml2.SignedRequestQuery(client, xml) : Saml2.ToRedirectQuery(xml)));
        }

        /// <summary>エラー画面が返ることを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="res">HttpResponseMessage</param>
        /// <returns>Task</returns>
        private async Task VerifyErrorScreenAsync(TestReport r, HttpResponseMessage res)
        {
            int status = (int)res.StatusCode;

            r.Verify("500 にしない", status != 500,
                "500 でない", (status == 500) ? "**500**" : "HTTP " + status);

            string body = System.Net.WebUtility.HtmlDecode(
                await res.Content.ReadAsStringAsync());

            r.Verify("エラー画面が開く", body.Contains("エラーが発生しました"),
                "エラー画面", body.Contains("エラーが発生しました") ? "エラー画面" : "**別の画面**");

            // **空の自動送信フォームを返していないこと**（#276 の (1) で直した形）。
            Dictionary<string, string> hidden = Html.HiddenInputs(body);

            bool emptyForm = hidden.ContainsKey("SAMLResponse")
                && string.IsNullOrEmpty(hidden["SAMLResponse"]);

            r.Verify("空の自動送信フォームではない", !emptyForm,
                "違う", emptyForm ? "**空のフォーム**（直す前の形）" : "違う");

            Assert.NotEqual(500, status);
        }

        #endregion
    }
}
