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
//* クラス名        ：CibaTests
//* クラス日本語名  ：EX-8 CIBA（認証デバイスとプッシュ通知はテストで置き換える）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/12  玄人 幸道         新規（プッシュ通知を送信箱で受け、認証デバイスの返答をテストが送る）（#196）
//*  2026/09/13  玄人 幸道         EX-8.3（返答の及ぶ範囲）・EX-8.4（別の利用者は承認できない）を追加
//*  2026/09/16  玄人 幸道         EX-8.4 の Skip を解消（2 人目の利用者でサインインできるようにした）
//*  2026/09/25  玄人 幸道         認証要求を request で送り、クライアント認証を添えるようにした（#234）
//*  2026/10/03  玄人 幸道         テスト利用者をターゲットごとに引く（#260）
//*  2026/10/30  玄人 幸道         認証デバイスの口を叩くトークンを、認証デバイスのクライアントで取る（#294）
//*  2026/11/04  玄人 幸道         クライアント名を改めた（TestClient1〜4・6。TestClient5 は種データの TestClient_36 へ移した）
//*  2026/12/08  玄人 幸道         ポーリングに DPoP の証明を添えるようにした（fapi_ciba の登録は、送信者に縛れないトークン要求を断る。#502）
//*  2026/12/08  玄人 幸道         fapi_ciba の /ciba_authz・CIBA のトークン要求を client_assertion で認証する（fapi_ciba は MTLS か private_key_jwt に限る。#501）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Extended
{
    /// <summary>
    /// EX-8. CIBA（OpenID Connect Client-Initiated Backchannel Authentication）。
    ///
    /// クライアントが、ユーザの**別の端末（認証デバイス）**に承認を求めてトークンを得る。
    ///
    ///   ユーザ       : 認証デバイスでサインインし、端末を登録する（POST /SetDeviceToken）
    ///   クライアント : 署名した認証リクエストを /ros に登録し、POST /ciba_authz で始める
    ///   サーバ       : 認証デバイスへプッシュ通知（FCM）を送る
    ///   ユーザ       : 認証デバイスで「許可 / 拒否」を押す（POST /ciba_result）
    ///   クライアント : POST /token（grant_type=urn:openid:params:grant-type:ciba）をポーリングする
    ///
    /// **認証デバイス（authentication_device）とプッシュ通知は、テストで置き換える。**
    /// サーバは FCM に送らず送信箱（FcmOutbox）にファイルとして書き（test.ps1 -Launch のときだけ）、
    /// テストはそれを受け取って、認証デバイスと同じ HTTP 要求（/SetDeviceToken・/ciba_result）を送る。
    ///
    /// /ciba_result は、**auth_req_id で 1 件を特定し、その要求が返答者宛てかを確かめてから**結果を書き込む。
    /// 以前はメモリのストアで auth_req_id を見ておらず、保留中の全ての要求へ書き込んでいた（EX-8.3 で回帰を見る）。
    /// </summary>
    [Collection(CibaTests.DeviceCollection)]
    public class CibaTests : TargetTestBase
    {
        /// <summary>
        /// **既定の利用者の行を書く**テストのコレクション（#224 / #260）。
        /// </summary>
        /// <remarks>
        /// **同じコレクションのクラスは、並行して動かない。**
        ///
        /// | 入れる理由 | クラス |
        /// |---|---|
        /// | **端末の登録は利用者ごとに 1 つ**で、並行すると奪い合い、プッシュ通知が別の端末へ行く（#224） | `CibaTests` / `CibaRequestTests` / `CibaClientModeTests` |
        /// | **同じ利用者の行を書く**ので、並行すると**先に書いた値が消える**（#260） | `UserClaimsTests` |
        ///
        /// **#260 で、テスト利用者はターゲットごとに分けた**（`super_tanaka_core` / `_netfx`）。
        /// それで**サイト間**の書き換え合いは消えたが、
        /// **同じサイトの中では、端末の登録（`DeviceToken`）と
        /// 非構造化データの保存（`UnstructuredData`）が同じ行を書く。**
        ///
        /// **実測（2026/10/03。`sql`）** : `UserClaimsTests` と CIBA の 3 クラスだけを回しても、
        /// **3 回に 1 回ほど `RT-230.1` が落ちた**（`usd1` に入れた値が消える）。
        /// **このコレクションに入れると、落ちなくなる。**
        /// </remarks>
        internal const string DeviceCollection = "既定の利用者の行を書くテスト";

        /// <summary>grant_type</summary>
        private const string GrantType = "urn:openid:params:grant-type:ciba";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CibaTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>ユーザ : 認証デバイスを登録する（POST /SetDeviceToken）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient（サインイン済み）</param>
        /// <returns>ユーザのアクセス トークンと、登録したデバイス・トークン</returns>
        internal static async Task<(string AccessToken, string DeviceToken)> RegisterDeviceAsync(
            TestReport r, IdPClient client)
        {
            // 認証デバイスは、サインインして得たユーザのトークンで、自分の宛先（device_token）を登録する。
            //  **認証デバイスのクライアントでトークンを取る**（#294。この口は、それ以外のクライアントのトークンを断る）。
            JsonResponse token = await Flows.RunAuthenticationDeviceFlowAsync(client);

            Assert.False(string.IsNullOrEmpty(token.AccessToken), "前提: ユーザの access_token が返ること");

            string deviceToken = "e2e-device-" + Guid.NewGuid().ToString("N");
            JsonResponse res = await client.SetDeviceTokenAsync(token.AccessToken, deviceToken);

            r.VerifyEqual("端末の登録 : HTTP 200", "200", ((int)res.StatusCode).ToString());
            r.VerifyEqual("端末の登録 : 本文は OK", "OK", res.Text);

            return (token.AccessToken, deviceToken);
        }

        /// <summary>クライアント : CIBA の認証リクエストを送る（/ros に登録 → POST /ciba_authz）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">CIBA のクライアント</param>
        /// <param name="bindingMessage">binding_message（認証デバイスに表示される）</param>
        /// <returns>JsonResponse</returns>
        internal static async Task<JsonResponse> StartAsync(
            IdPClient client, ClientRegistration reg, string bindingMessage)
        {
            string requestUri = await RequestObjectBuilder.RegisterAsync(client,
                await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId, new Dictionary<string, object>()
                {
                    // **static ヘルパなので、client からターゲットを引く**（#260）。
                    { "login_hint", TestEnv.TestUserName(client.Target.Key) },
                    { "binding_message", bindingMessage }
                }));

            Assert.False(string.IsNullOrEmpty(requestUri), "前提: /ros が CIBA の要求を受け付けること");

            // CIBA Core 7.1 : この口はクライアント認証が要る（#234 の段階 3）。
            //   **client_assertion（private_key_jwt）で認証する**（fapi_ciba の登録は、MTLS か private_key_jwt に限る。#501）。
            return await client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
            {
                { "request_uri", requestUri }
            }, reg.ClientId);
        }

        /// <summary>クライアント : トークンを要求する（ポーリングの 1 回分）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">CIBA のクライアント</param>
        /// <param name="authReqId">auth_req_id</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **DPoP の証明を添える**（fapi_ciba の登録は、DPoP の鍵にも証明書にも縛れないトークン要求を断る。
        /// FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 5。#502）。**縛ること自体は `RT-502.1` が測る。**
        /// </remarks>
        internal static Task<JsonResponse> PollAsync(IdPClient client, ClientRegistration reg, string authReqId)
        {
            //  **client_assertion（private_key_jwt）で認証する**（fapi_ciba の登録は、MTLS か private_key_jwt に限る。#501）。
            return client.TokenWithDPoPAsync(new Dictionary<string, string>()
            {
                { "grant_type", GrantType },
                { "auth_req_id", authReqId },
                { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                { "client_assertion", client.ClientAssertion(reg.ClientId) }
            });
        }

        /// <summary>サーバ → 認証デバイス : プッシュ通知を受け取る（送信箱）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="authReqId">auth_req_id</param>
        /// <param name="deviceToken">登録したデバイス・トークン</param>
        /// <returns>プッシュ通知</returns>
        internal static async Task<FcmOutbox.Message> ReceivePushAsync(
            TestReport r, IdPClient client, string authReqId, string deviceToken)
        {
            FcmOutbox.Message push = await FcmOutbox.WaitForAsync(
                client.Target, "auth_req_id", authReqId, TimeSpan.FromSeconds(10));

            r.Verify("プッシュ通知が送られる（auth_req_id を載せて）", push != null,
                "送信箱に届く", push != null ? "届いた" : "**届かない**");

            Assert.True(push != null, "前提: プッシュ通知が送信箱に届くこと");

            r.Verify("宛先は、登録した端末", push.Token == deviceToken,
                "登録した device_token", push.Token == deviceToken ? "一致" : "**別の宛先**");

            return push;
        }

        /// <summary>EX-8.1 許可</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task EX0801_認証デバイスで許可するとクライアントはトークンを取得できる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("EX-8.1",
                    "認証デバイスで許可すると、クライアントはトークンを取得できる",
                    "CIBA の本筋。ユーザは、クライアントの画面ではなく**手元の認証デバイス**で承認する。"
                    + "承認までは authorization_pending を返し、**承認した後にだけトークンを出す**こと。"
                    + "プッシュ通知は、登録した端末に、要求の binding_message を載せて届くこと。",
                    "CIBA Core §7（認証リクエスト）/ §10（ポーリング）/ §11（authorization_pending）/ #196");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);
                string bindingMessage = "E2E-" + Guid.NewGuid().ToString("N").Substring(0, 8);

                r.Target("client_name=" + KnownClients.FapiCibaClient + " / login_hint=" + TestEnv.TestUserName(targetKey)
                    + "（認証デバイスとプッシュ通知は、テストで置き換える）");

                r.Step("(1) ユーザ : 認証デバイスを登録する（POST /SetDeviceToken）");

                (string AccessToken, string DeviceToken) device = await RegisterDeviceAsync(r, client);

                r.Step("(2) クライアント : CIBA の認証リクエストを送る（/ros に登録 → POST /ciba_authz）");

                JsonResponse start = await StartAsync(client, reg, bindingMessage);
                string authReqId = start.String("auth_req_id");

                r.VerifyEqual("認証リクエスト : HTTP 200", "200", ((int)start.StatusCode).ToString());

                r.Verify("auth_req_id が返る", !string.IsNullOrEmpty(authReqId),
                    "auth_req_id あり", string.IsNullOrEmpty(authReqId) ? start.ToString() : "あり（値は伏せる）");

                Assert.False(string.IsNullOrEmpty(authReqId), "前提: auth_req_id が返ること");

                r.Step("(3) サーバ → 認証デバイス : プッシュ通知を受け取る（送信箱）");

                FcmOutbox.Message push = await ReceivePushAsync(r, client, authReqId, device.DeviceToken);

                string shown;
                push.Data.TryGetValue("binding_message", out shown);
                r.VerifyEqual("binding_message が載る", bindingMessage, shown);

                r.Step("(4) クライアント : 承認の前にポーリングする");

                JsonResponse pending = await PollAsync(client, reg, authReqId);

                r.VerifyEqual("authorization_pending が返る", "authorization_pending", pending.Error);

                r.Verify("トークンを出さない", string.IsNullOrEmpty(pending.AccessToken),
                    "access_token を返さない", pending.AccessToken == null ? "返さなかった" : "**返してしまった**");

                r.Step("(5) ユーザ : 認証デバイスで「許可」を押す（POST /ciba_result、result=true）");

                JsonResponse answer = await client.CibaPushResultAsync(device.AccessToken, authReqId, "true");

                r.VerifyEqual("返答 : HTTP 200", "200", ((int)answer.StatusCode).ToString());
                r.VerifyEqual("返答 : 本文は OK", "OK", answer.Text);

                r.Step("(6) クライアント : もう一度ポーリングする");

                JsonResponse granted = await PollAsync(client, reg, authReqId);

                r.Verify("access_token が返る", !string.IsNullOrEmpty(granted.AccessToken),
                    "access_token あり",
                    granted.AccessToken == null ? "なし（" + granted.ToString() + "）" : "あり（値は伏せる）");

                r.Observe("id_token", string.IsNullOrEmpty(granted.IdToken) ? "返らない" : "返る",
                    "CIBA Core は、成功のトークン応答に id_token を含めるとしている。");

                r.Done();
            }
        }

        /// <summary>EX-8.2 拒否</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task EX0802_認証デバイスで拒否するとaccess_denied(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("EX-8.2",
                    "認証デバイスで拒否すると、クライアントには access_denied を返す",
                    "ユーザが身に覚えのない要求を**手元で断れる**ことが、CIBA の安全性の要。"
                    + "拒否した要求で、トークンが出てはならない。",
                    "CIBA Core §11（access_denied）/ #196");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("client_name=" + KnownClients.FapiCibaClient + " / login_hint=" + TestEnv.TestUserName(targetKey)
                    + "（認証デバイスとプッシュ通知は、テストで置き換える）");

                r.Step("(1) ユーザ : 認証デバイスを登録する（POST /SetDeviceToken）");

                (string AccessToken, string DeviceToken) device = await RegisterDeviceAsync(r, client);

                r.Step("(2) クライアント : CIBA の認証リクエストを送る");

                JsonResponse start = await StartAsync(client, reg, "E2E-deny");
                string authReqId = start.String("auth_req_id");

                Assert.False(string.IsNullOrEmpty(authReqId), "前提: auth_req_id が返ること（" + start.ToString() + "）");

                r.Step("(3) サーバ → 認証デバイス : プッシュ通知を受け取る（送信箱）");

                await ReceivePushAsync(r, client, authReqId, device.DeviceToken);

                r.Step("(4) ユーザ : 認証デバイスで「拒否」を押す（POST /ciba_result、result=false）");

                JsonResponse answer = await client.CibaPushResultAsync(device.AccessToken, authReqId, "false");

                r.VerifyEqual("返答 : HTTP 200", "200", ((int)answer.StatusCode).ToString());
                r.VerifyEqual("返答 : 本文は OK", "OK", answer.Text);

                r.Step("(5) クライアント : ポーリングする");

                JsonResponse denied = await PollAsync(client, reg, authReqId);

                r.VerifyEqual("access_denied が返る", "access_denied", denied.Error);

                r.Verify("トークンを出さない", string.IsNullOrEmpty(denied.AccessToken),
                    "access_token を返さない", denied.AccessToken == null ? "返さなかった" : "**返してしまった**");

                r.Done();
            }
        }

        /// <summary>EX-8.3 返答は、その auth_req_id だけに効く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task EX0803_返答はそのauth_req_idだけに効く(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("EX-8.3",
                    "返答は、その auth_req_id の要求だけに効く（他の保留中の要求に波及しない）",
                    "**返答は 1 つの要求に閉じなければならない。** 以前はメモリのストアで auth_req_id を見ておらず、"
                    + "1 つの「許可」が保留中の全ての要求に書き込まれた。"
                    + "この状態では、承認していない要求にもトークンが出てしまう。",
                    "CIBA Core §10（ポーリング）/ §11（authorization_pending）");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("client_name=" + KnownClients.FapiCibaClient + " / login_hint=" + TestEnv.TestUserName(targetKey)
                    + "（同じ利用者の要求を 2 件、同時に保留にする）");

                r.Step("(1) ユーザ : 認証デバイスを登録する（POST /SetDeviceToken）");

                (string AccessToken, string DeviceToken) device = await RegisterDeviceAsync(r, client);

                r.Step("(2) クライアント : CIBA の認証リクエストを 2 件送る（A と B）");

                JsonResponse startA = await StartAsync(client, reg, "E2E-scope-A");
                string authReqIdA = startA.String("auth_req_id");

                JsonResponse startB = await StartAsync(client, reg, "E2E-scope-B");
                string authReqIdB = startB.String("auth_req_id");

                Assert.False(string.IsNullOrEmpty(authReqIdA), "前提: A の auth_req_id が返ること");
                Assert.False(string.IsNullOrEmpty(authReqIdB), "前提: B の auth_req_id が返ること");

                r.Verify("2 件の auth_req_id は別のもの", authReqIdA != authReqIdB,
                    "A と B で異なる", authReqIdA != authReqIdB ? "異なる" : "**同じ値**");

                r.Step("(3) サーバ → 認証デバイス : 2 件のプッシュ通知を受け取る（送信箱）");

                await ReceivePushAsync(r, client, authReqIdA, device.DeviceToken);
                await ReceivePushAsync(r, client, authReqIdB, device.DeviceToken);

                r.Step("(4) ユーザ : A だけに「許可」を返す（POST /ciba_result）");

                JsonResponse answer = await client.CibaPushResultAsync(device.AccessToken, authReqIdA, "true");

                r.VerifyEqual("返答 : HTTP 200", "200", ((int)answer.StatusCode).ToString());
                r.VerifyEqual("返答 : 本文は OK", "OK", answer.Text);

                r.Step("(5) クライアント : B をポーリングする（まだ誰も返答していない）");

                JsonResponse pollB = await PollAsync(client, reg, authReqIdB);

                r.VerifyEqual("B は authorization_pending のまま", "authorization_pending", pollB.Error);

                r.Verify("B にトークンを出さない", string.IsNullOrEmpty(pollB.AccessToken),
                    "access_token を返さない", pollB.AccessToken == null ? "返さなかった" : "**返してしまった**");

                r.Step("(6) クライアント : A をポーリングする（許可済み）");

                JsonResponse pollA = await PollAsync(client, reg, authReqIdA);

                r.Verify("A にはトークンを出す", !string.IsNullOrEmpty(pollA.AccessToken),
                    "access_token を返す", string.IsNullOrEmpty(pollA.AccessToken) ? "**返らない**" : "返った");

                r.Done();
            }
        }

        /// <summary>EX-8.4 別の利用者は承認できない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task EX0804_別の利用者は承認できない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("EX-8.4",
                    "別の利用者のトークンでは、他人の CIBA 要求を承認できない",
                    "**承認は、要求が宛てられた利用者だけができなければならない。**"
                    + "他人が承認できると、本人の知らないうちにクライアントへトークンが出る。"
                    + "要求が無い場合と自分宛てでない場合は、**同じ応答**で返すこと"
                    + "（区別すると auth_req_id の存在を推測できる）。",
                    "CIBA Core §7（認証リクエストは特定の利用者に宛てられる）");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("宛先の利用者 = " + TestEnv.TestUserName(targetKey)
                    + " / 返答するのは " + TestEnv.SecondUserName(targetKey));

                r.Step("(1) 宛先の利用者 : 認証デバイスを登録し、CIBA の要求を 1 件保留にする");

                (string AccessToken, string DeviceToken) device = await RegisterDeviceAsync(r, client);

                JsonResponse start = await StartAsync(client, reg,
                    "E2E-" + Guid.NewGuid().ToString("N").Substring(0, 8));
                string authReqId = start.String("auth_req_id");

                Assert.False(string.IsNullOrEmpty(authReqId), "前提: auth_req_id が返ること");

                await ReceivePushAsync(r, client, authReqId, device.DeviceToken);

                r.Step("(2) **別の利用者**のトークンを得る");

                // **別の利用者では、端末（device_token）を登録しない。**
                //   RT-210.1（#210）が、この利用者を「端末が無い利用者」として使っているため。
                //   ここで要るのはアクセス トークンだけで、端末の登録は要らない。
                using (IdPClient other = await this.SignedInClientAsync(targetKey, TestEnv.SecondUserName(targetKey)))
                {
                    //  **認証デバイスのクライアントでトークンを取る**（#294。この口は、それ以外のクライアントのトークンを断る）。
                    JsonResponse otherToken = await Flows.RunAuthenticationDeviceFlowAsync(other);

                    Assert.False(string.IsNullOrEmpty(otherToken.AccessToken),
                        "前提: 別の利用者の access_token が返ること");

                    r.Verify("別の利用者のトークンである", otherToken.AccessToken != device.AccessToken,
                        "宛先の利用者とは別のトークン",
                        otherToken.AccessToken != device.AccessToken ? "別のトークン" : "**同じトークン**");

                    r.Step("(3) 別の利用者のトークンで、その auth_req_id に「許可」を送る");

                    JsonResponse answer = await other.CibaPushResultAsync(otherToken.AccessToken, authReqId, "true");

                    r.VerifyEqual("返答 : HTTP 400", "400", ((int)answer.StatusCode).ToString());
                    r.VerifyEqual("返答 : 本文は NG", "NG", answer.Text);
                }

                r.Step("(4) クライアント : ポーリングしても、まだ承認されていない");

                JsonResponse pending = await PollAsync(client, reg, authReqId);

                r.VerifyEqual("authorization_pending のまま", "authorization_pending", pending.Error);

                r.Verify("トークンを出さない", string.IsNullOrEmpty(pending.AccessToken),
                    "access_token を返さない", pending.AccessToken == null ? "返さなかった" : "**返してしまった**");

                r.Step("(5) 対照 : 宛先の利用者が「許可」を送るとトークンが出る");

                JsonResponse ok = await client.CibaPushResultAsync(device.AccessToken, authReqId, "true");

                r.VerifyEqual("宛先の利用者の返答 : HTTP 200", "200", ((int)ok.StatusCode).ToString());

                JsonResponse granted = await PollAsync(client, reg, authReqId);

                r.Verify("access_token が返る", !string.IsNullOrEmpty(granted.AccessToken),
                    "access_token あり",
                    granted.AccessToken == null ? "なし（" + granted.ToString() + "）" : "あり（値は伏せる）");

                r.Done();
            }
        }
    }
}
