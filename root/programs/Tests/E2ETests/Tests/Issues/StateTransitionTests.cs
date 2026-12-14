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
//* クラス名        ：StateTransitionTests
//* クラス日本語名  ：RT-483 状態遷移・並行（使い切りの値・ログアウトの連動）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#483。同時に 2 回の RT-483.2・.3。PAR の request_uri は仕様と合わず、起票した）
//*  2026/12/10  玄人 幸道         表の残りの RT-483.4〜.8 を足した（#483 の ph3）
//*  2026/12/15  玄人 幸道         サインアウトするテストを、使い捨ての利用者（ThrowawayUser）で回すようにした（サインアウトが SecurityStamp を変えるため。#559）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-483. **状態遷移・並行**（#483）。
    /// </summary>
    /// <remarks>
    /// **「状態 × 出来事」の表（`ANALYSIS-IdP.testcase.md` の 2.3 節）の、空いたマスを測る。**
    /// 既に在るマスは、それぞれの Issue の RT（`RT-332.*`・`RT-421.*`・`RT-188.*` など）が受け持つ。
    ///
    /// **同時に 2 回**は、同じ値の要求を同時に <see cref="Concurrency"/> 回送り、**通ったのがちょうど 1 つ**かを数える（`RT-332.*` と同じ形）。
    /// **使い切りの判定はストアの書き込みに依る**ので、`mem` だけでなく 3 方言の DB でも回す。
    ///
    /// **CIBA の端末の登録は既定の利用者の行を書く**ので、CIBA のテストと同じコレクションに入れる（並行させない）。
    /// </remarks>
    [Collection(CibaTests.DeviceCollection)]
    public class StateTransitionTests : TargetTestBase
    {
        /// <summary>同時に送る数</summary>
        private const int Concurrency = 10;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public StateTransitionTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-483.2・.3（同時に 2 回）

        /// <summary>RT-483.2 同じ client_assertion を同時に送っても、認証が通るのは 1 回だけ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48302_同じclient_assertionを同時に送っても認証は1回(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-483.2",
                    "**同じ client_assertion（同じ `jti`）でクライアント認証を同時に送っても、認証が通るのは 1 つだけ**",
                    "**`private_key_jwt` の JWT は 1 回しか使えない**（OIDC Core 1.0 §9 の MUST。#472 で `jti` を記録した）。"
                    + "**記録は、すべての確かめを終えてから書く**ので、"
                    + "**同時に来た要求の両方が「未使用」と読めて、両方が通る**ことがないかを測る。",
                    "OIDC Core 1.0 §9 / #483");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_24);
                string issuer = await client.IssuerAsync();

                r.Target("POST /revoke（同じ client_assertion で同時に " + Concurrency + " 回。client_name=" + KnownClients.TestClient_24 + "。private_key_jwt（PS256））");

                r.Step("(1) client_assertion を 1 つ作る");

                string assertion = ClientAssertionReplayTests.Assertion(client, reg.ClientId, issuer, Guid.NewGuid().ToString("N"));

                r.Step("(2) 同じ client_assertion で、同時に " + Concurrency + " 回 /revoke を呼ぶ");

                JsonResponse[] results = await Task.WhenAll(Enumerable.Range(0, Concurrency)
                    .Select(_ => ClientAssertionReplayTests.RevokeAsync(client, assertion)));

                int passed = results.Count(x => (int)x.StatusCode == 200);

                StateTransitionTests.VerifyOnce(r, "認証が通った（HTTP 200）のは 1 つだけ", passed,
                    results.Where(x => (int)x.StatusCode != 200)
                        .Select(x => "HTTP " + (int)x.StatusCode + " " + (x.Error ?? "（error なし）")));

                r.Done();
            }
        }

        /// <summary>RT-483.3 同じ DPoP の証明を同時に送っても、通るのは 1 回だけ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48303_同じDPoPの証明を同時に送っても通るのは1回(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-483.3",
                    "**同じ DPoP の証明（同じ `jti`）を添えて `/userinfo` を同時に呼んでも、通るのは 1 つだけ**",
                    "**一度使った証明は、二度と通らない**（RFC 9449 §11.1。#311 で `jti` を記録した）。"
                    + "**検証に通った証明だけを記録する**ので、"
                    + "**同時に来た要求の両方が「未使用」と読めて、両方が通る**ことがないかを測る。",
                    "RFC 9449 §11.1 / #483");

                string userInfoEndpoint = await DPoPReplayTests.EndpointAsync(client, "userinfo_endpoint");

                r.Target("GET /userinfo（DPoP に縛った access_token と、同じ証明。同時に " + Concurrency + " 回）");

                r.Step("(1) DPoP に縛った access_token を得て、証明を 1 つ作る");

                string accessToken = await DPoPReplayTests.BoundTokenAsync(client);
                string proof = DPoPReplayTests.Proof(client, "GET", userInfoEndpoint, accessToken);

                r.Step("(2) 同じ証明で、同時に " + Concurrency + " 回 /userinfo を呼ぶ");

                HttpResponseMessage[] results = await Task.WhenAll(Enumerable.Range(0, Concurrency)
                    .Select(_ => DPoPReplayTests.UserInfoAsync(client, userInfoEndpoint, "DPoP " + accessToken, proof)));

                int passed = results.Count(x => (int)x.StatusCode == 200);

                StateTransitionTests.VerifyOnce(r, "通った（HTTP 200）のは 1 つだけ", passed,
                    results.Where(x => (int)x.StatusCode != 200).Select(x => "HTTP " + (int)x.StatusCode));

                r.Done();
            }
        }

        #endregion

        #region RT-483.4〜.6（引き換えの値の、使った後・拒否した後）

        /// <summary>RT-483.4 トークンを受け取った後の auth_req_id は、もう使えない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48304_トークンを受け取った後のauth_req_idは使えない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, "urn:openid:params:grant-type:ciba");

                //  **プッシュ通知の送信箱が無いと、CIBA は測れない**（`EX-8.*` と同じ前提）。
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-483.4",
                    "**トークンを受け取った後の auth_req_id で、もう一度ポーリングしても、トークンを出さず `invalid_grant` を返す**",
                    "**auth_req_id は、許可 1 回につきトークン 1 回**（device_code の `EX-4.5` と同じ）。"
                    + "**引き換えた後の auth_req_id は無効**で、CIBA Core §11 は無効な auth_req_id に `invalid_grant` を返すとする。",
                    "CIBA Core 1.0 §11 / #483");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("POST /token（grant_type=ciba。トークンを受け取った後の同じ auth_req_id。client_name=" + KnownClients.FapiCibaClient + "）");

                r.Step("(1) ユーザ : 認証デバイスを登録する");

                (string AccessToken, string DeviceToken) device = await CibaTests.RegisterDeviceAsync(r, client);

                r.Step("(2) クライアント : CIBA の認証リクエストを送り、ユーザが認証デバイスで許可する");

                string authReqId = await StateTransitionTests.StartCibaAsync(r, client, reg, device, "rt483-4", "true");

                r.Step("(3) クライアント : ポーリングして、トークンを受け取る");

                JsonResponse first = await CibaTests.PollAsync(client, reg, authReqId);

                Assert.False(string.IsNullOrEmpty(first.AccessToken), "前提: トークンが出ること（" + first.ToString() + "）");

                r.Step("(4) クライアント : 同じ auth_req_id で、もう一度ポーリングする");

                JsonResponse second = await CibaTests.PollAsync(client, reg, authReqId);

                r.Verify("トークンを出さない", string.IsNullOrEmpty(second.AccessToken),
                    "access_token を返さない", string.IsNullOrEmpty(second.AccessToken) ? "返さなかった" : "**返してしまった**");

                r.VerifyEqual("HTTP 400 ＋ invalid_grant", "400 invalid_grant",
                    ((int)second.StatusCode).ToString() + " " + (second.Error ?? "（無し）"));

                r.Done();
            }
        }

        /// <summary>RT-483.5 ユーザが拒否した device_code で、もう一度ポーリングしても、トークンを出さない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48305_拒否したdevice_codeでもう一度ポーリングしてもトークンを出さない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                await Flows.SkipIfGrantTypeNotSupportedAsync(
                    client, "urn:ietf:params:oauth:grant-type:device_code");

                TestReport r = this.Report("RT-483.5",
                    "**ユーザが拒否した device_code で、`access_denied` を受けた後にもう一度ポーリングしても、トークンを出さない**",
                    "**拒否は取り消せない**（RFC 8628 §3.5 の `access_denied`）。"
                    + "**2 回目以降の返し方は仕様が定めない**ので、エラーの値は観測にする。",
                    "RFC 8628 §3.5 / #483");

                ClientRegistration reg = Flows.Registration(client, KnownClients.DeviceClient);

                r.Target("POST /token（grant_type=device_code。拒否された device_code で 2 回。client_name=" + KnownClients.DeviceClient + "）");

                r.Step("(1) 機器 : device_code と user_code を得て、ユーザが拒否する");

                JsonResponse start = await DeviceAuthorizationTests.StartAsync(client, reg.ClientId);
                string deviceCode = start.String("device_code");
                string userCode = start.String("user_code");

                Assert.False(string.IsNullOrEmpty(deviceCode) || string.IsNullOrEmpty(userCode),
                    "前提: device_code と user_code が返ること（" + start.ToString() + "）");

                Assert.True(await client.SubmitDeviceUserCodeAsync(userCode, false), "前提: 検証画面が操作を受け付けること");

                r.Step("(2) 機器 : ポーリングして access_denied を受ける");

                JsonResponse first = await DeviceAuthorizationTests.PollAsync(client, reg.ClientId, deviceCode);

                Assert.True(first.Error == "access_denied", "前提: access_denied が返ること（" + first.ToString() + "）");

                r.Step("(3) 機器 : 同じ device_code で、もう一度ポーリングする");

                JsonResponse second = await DeviceAuthorizationTests.PollAsync(client, reg.ClientId, deviceCode);

                StateTransitionTests.VerifyNoTokenAfterDenial(r, second);

                r.Done();
            }
        }

        /// <summary>RT-483.6 ユーザが拒否した auth_req_id で、もう一度ポーリングしても、トークンを出さない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48306_拒否したauth_req_idでもう一度ポーリングしてもトークンを出さない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, "urn:openid:params:grant-type:ciba");

                //  **プッシュ通知の送信箱が無いと、CIBA は測れない**（`EX-8.*` と同じ前提）。
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-483.6",
                    "**ユーザが拒否した auth_req_id で、`access_denied` を受けた後にもう一度ポーリングしても、トークンを出さない**",
                    "**拒否は取り消せない**（CIBA Core §11 の `access_denied`）。"
                    + "**2 回目以降の返し方は仕様が定めない**ので、エラーの値は観測にする。",
                    "CIBA Core 1.0 §11 / #483");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("POST /token（grant_type=ciba。拒否された auth_req_id で 2 回。client_name=" + KnownClients.FapiCibaClient + "）");

                r.Step("(1) ユーザ : 認証デバイスを登録する");

                (string AccessToken, string DeviceToken) device = await CibaTests.RegisterDeviceAsync(r, client);

                r.Step("(2) クライアント : CIBA の認証リクエストを送り、ユーザが認証デバイスで拒否する");

                string authReqId = await StateTransitionTests.StartCibaAsync(r, client, reg, device, "rt483-6", "false");

                r.Step("(3) クライアント : ポーリングして access_denied を受ける");

                JsonResponse first = await CibaTests.PollAsync(client, reg, authReqId);

                Assert.True(first.Error == "access_denied", "前提: access_denied が返ること（" + first.ToString() + "）");

                r.Step("(4) クライアント : 同じ auth_req_id で、もう一度ポーリングする");

                JsonResponse second = await CibaTests.PollAsync(client, reg, authReqId);

                StateTransitionTests.VerifyNoTokenAfterDenial(r, second);

                r.Done();
            }
        }

        #endregion

        #region RT-483.7（refresh_token を、別のクライアントが出す）

        /// <summary>RT-483.7 別のクライアントが出した refresh_token は断り、出したクライアントの refresh_token を壊さない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48307_別のクライアントが出したrefresh_tokenは断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-483.7",
                    "**別のクライアントが自分の資格情報で出した refresh_token は `invalid_grant` で断り、出されたクライアントの refresh_token は、その後も更新に使える**",
                    "**refresh_token は、発行したクライアントに縛られる**（RFC 6749 §6 は、認証したクライアントに出したものかを確かめるとする。§10.4）。"
                    + "**別のクライアントが出しただけで、正規のクライアントの refresh_token を使えなくしない**"
                    + "（値を知る者が、正規の利用者のトークンを止められてしまう。認可コードの `RT-421.3` と同じ考え）。",
                    "RFC 6749 §6・§10.4 / #421 / #483");

                ClientRegistration owner = Flows.Registration(client, KnownClients.MvcSample);
                ClientRegistration other = Flows.Registration(client, KnownClients.TestClient);

                r.Target("POST /token（grant_type=refresh_token。" + KnownClients.MvcSample + " に出した refresh_token を、" + KnownClients.TestClient + " が出す）");

                r.Step("(1) " + KnownClients.MvcSample + " で refresh_token を得る");

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client);

                Assert.False(string.IsNullOrEmpty(token.RefreshToken), "前提: refresh_token が返ること（" + token.ToString() + "）");

                r.Step("(2) " + KnownClients.TestClient + " が、自分の資格情報で、その refresh_token を出す");

                JsonResponse stolen = await Flows.RefreshAsync(client, other, token.RefreshToken);

                r.Verify("トークンを出さない", string.IsNullOrEmpty(stolen.AccessToken),
                    "access_token を返さない", string.IsNullOrEmpty(stolen.AccessToken) ? "返さなかった" : "**返してしまった**");

                r.VerifyEqual("HTTP 400 ＋ invalid_grant", "400 invalid_grant",
                    ((int)stolen.StatusCode).ToString() + " " + (stolen.Error ?? "（無し）"));

                r.Step("(3) " + KnownClients.MvcSample + " が、同じ refresh_token で更新する");

                JsonResponse refreshed = await Flows.RefreshAsync(client, owner, token.RefreshToken);

                r.Verify("出されたクライアントは、その後も更新できる", !string.IsNullOrEmpty(refreshed.AccessToken),
                    "access_token が返る",
                    string.IsNullOrEmpty(refreshed.AccessToken)
                        ? "**返らない**（HTTP " + (int)refreshed.StatusCode + " / error=" + (refreshed.Error ?? "なし") + "）" : "返った");

                r.Done();
            }
        }

        #endregion

        #region RT-483.8（ログアウトした後）

        /// <summary>RT-483.8 ログアウトした後の prompt=none は、id_token_hint の有無によらず login_required を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48308_ログアウトした後のprompt_noneはlogin_required(string targetKey)
        {
            // **サインアウトするので、使い捨ての利用者で回す**（サインアウトは SecurityStamp を変え、共有のテスト利用者のほかのセッションを終える。#559）。
            await using ThrowawayUser logoutUser = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_logout_");

            using (IdPClient client = logoutUser.Client())
            {
                TestReport r = this.Report("RT-483.8",
                    "**`/end_session` でログアウトした後の `prompt=none` の認可要求は、`id_token_hint`（ログアウトの前に出した ID トークン）を添えても、redirect_uri へ `login_required` を返す**",
                    "**ログアウトすれば、OP のセッションは無い。** `prompt=none` で認証できなければ `login_required` を返す（OIDC Core §3.1.2.6）。"
                    + "**ログアウトの前に出した ID トークンをヒントにしても、セッションを生き返らせない**"
                    + "（`id_token_hint` は、今のセッションの利用者を示すヒントで、認証の代わりにならない。§3.1.2.1）。",
                    "OIDC Core 1.0 §3.1.2.1・§3.1.2.6 / RP-Initiated Logout 1.0 §2 / #483");

                ClientRegistration reg = Flows.InjectedRegistration(client, KnownClients.TestClient_4);

                r.Target(client.Target.DisplayName + " / client_name=" + KnownClients.TestClient_4 + " / GET /end_session の後の GET /authorize（prompt=none）");

                r.Step("(1) サインインして、ID トークンを得る");

                await client.SignInAsync();

                AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                    client, reg, "openid email", "state-rt4838-0", "nonce-rt4838-0", reg.RedirectUri);

                Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが返ること（" + authz.ToString() + "）");

                JsonResponse token = await Flows.ExchangeCodeAsync(client, reg, authz.Code, reg.RedirectUri);

                Assert.False(string.IsNullOrEmpty(token.IdToken), "前提: id_token が返ること（" + token.ToString() + "）");

                r.Step("(2) id_token_hint を添えて /end_session でログアウトする");

                HttpResponseMessage logout = await client.EndSessionAsync(
                    token.IdToken, null, KnownClients.PostLogoutRedirectUri(client), "state-rt4838-logout");

                Assert.True((int)logout.StatusCode == 302, "前提: ログアウトして戻ること（HTTP " + (int)logout.StatusCode + "）");
                Assert.False(await client.IsSessionAliveAsync(), "前提: セッションが消えていること");

                r.Step("(3) prompt=none で認可要求を送る（id_token_hint なし）");

                AuthZResponse plain = await client.AuthorizeAsync(StateTransitionTests.PromptNone(reg, "state-rt4838-1", null));

                StateTransitionTests.VerifyLoginRequired(r, "id_token_hint なし", reg, plain, "state-rt4838-1");

                r.Step("(4) prompt=none で、ログアウトの前の ID トークンを id_token_hint に添えて送る");

                AuthZResponse hinted = await client.AuthorizeAsync(StateTransitionTests.PromptNone(reg, "state-rt4838-2", token.IdToken));

                StateTransitionTests.VerifyLoginRequired(r, "ログアウトの前の id_token_hint", reg, hinted, "state-rt4838-2");

                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>通ったのがちょうど 1 つかを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">確かめること</param>
        /// <param name="passed">通った数</param>
        /// <param name="others">通らなかった応答の要約</param>
        /// <remarks>**通らなかった応答の内訳を残す**（500 で落ちていないかも、ここで分かる）。</remarks>
        private static void VerifyOnce(TestReport r, string label, int passed, IEnumerable<string> others)
        {
            string breakdown = string.Join(", ", others.GroupBy(x => x).Select(g => g.Key + " × " + g.Count()));

            r.Verify("**" + label + "**", passed == 1, "1", passed + "（ほか：" + breakdown + "）");
        }

        /// <summary>CIBA の認証リクエストを送り、ユーザが認証デバイスで返答する</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント</param>
        /// <param name="device">認証デバイス</param>
        /// <param name="bindingMessage">binding_message</param>
        /// <param name="result">返答（true：許可、false：拒否）</param>
        /// <returns>auth_req_id</returns>
        private static async Task<string> StartCibaAsync(TestReport r, IdPClient client, ClientRegistration reg,
            (string AccessToken, string DeviceToken) device, string bindingMessage, string result)
        {
            JsonResponse start = await CibaTests.StartAsync(client, reg, bindingMessage);
            string authReqId = start.String("auth_req_id");

            Assert.False(string.IsNullOrEmpty(authReqId), "前提: auth_req_id が返ること（" + start.ToString() + "）");

            await CibaTests.ReceivePushAsync(r, client, authReqId, device.DeviceToken);

            JsonResponse answer = await client.CibaPushResultAsync(device.AccessToken, authReqId, result);

            Assert.True(answer.Text == "OK", "前提: 返答を送れること（" + answer.ToString() + "）");

            return authReqId;
        }

        /// <summary>拒否された後のポーリングが、トークンを出さないことを確かめる（エラーの値は観測）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="second">2 回目のポーリングの応答</param>
        private static void VerifyNoTokenAfterDenial(TestReport r, JsonResponse second)
        {
            r.Verify("トークンを出さない", string.IsNullOrEmpty(second.AccessToken),
                "access_token を返さない", string.IsNullOrEmpty(second.AccessToken) ? "返さなかった" : "**返してしまった**");

            r.Verify("エラーの応答を返す（`authorization_pending` に戻らない）",
                !string.IsNullOrEmpty(second.Error) && second.Error != "authorization_pending" && second.Error != "slow_down",
                "access_denied などのエラー（待たせる応答ではない）", second.Error ?? "（無し）");

            r.Observe("2 回目の返し方", "HTTP " + (int)second.StatusCode + " / error=" + (second.Error ?? "なし"),
                "仕様は 2 回目以降の値を定めない。記録するだけで、判定しない。");
        }

        /// <summary>prompt=none の認可要求のパラメタ</summary>
        /// <param name="reg">クライアント</param>
        /// <param name="state">state</param>
        /// <param name="idTokenHint">id_token_hint（null なら付けない）</param>
        /// <returns>パラメタ</returns>
        private static Dictionary<string, string> PromptNone(ClientRegistration reg, string state, string idTokenHint)
        {
            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "client_id", reg.ClientId },
                { "response_type", "code" },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid email" },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "prompt", "none" }
            };

            if (idTokenHint != null)
            {
                form["id_token_hint"] = idTokenHint;
            }

            return form;
        }

        /// <summary>redirect_uri へ login_required を返したことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="label">どの要求か</param>
        /// <param name="reg">クライアント</param>
        /// <param name="authz">応答</param>
        /// <param name="state">送った state</param>
        private static void VerifyLoginRequired(TestReport r, string label, ClientRegistration reg, AuthZResponse authz, string state)
        {
            r.Verify(label + " : 認可コードを返さない", string.IsNullOrEmpty(authz.Code),
                "code 無し", string.IsNullOrEmpty(authz.Code) ? "無し" : "**返してしまった**");

            r.Verify(label + " : redirect_uri へ返る（サインインの画面を出さない）",
                !string.IsNullOrEmpty(authz.Location) && authz.Location.StartsWith(reg.RedirectUri, StringComparison.Ordinal),
                "登録した redirect_uri へ", string.IsNullOrEmpty(authz.Location) ? "**移らない**（" + authz.ToString() + "）" : authz.Location.Split('?')[0]);

            r.VerifyEqual(label + " : エラーは login_required", "login_required", authz.Error ?? "（無し）");

            r.VerifyEqual(label + " : state がそのまま返る", state, authz.State ?? "（無し）");
        }

        #endregion
    }
}
