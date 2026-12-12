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
//* クラス名        ：StateTransitionBackChannelTests
//* クラス日本語名  ：RT-483 状態遷移・並行（Back-Channel Logout の伝達の失敗）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規（#483 の RT-483.9）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-483.9. **Back-Channel Logout で、一部の RP への伝達が失敗しても、ほかの RP に伝え、ログアウトは終わる**（#483）。
    /// </summary>
    /// <remarks>
    /// **受信箱はサイトに 1 つで、テストの間で共有する**ので、`RT-310.*` と同じコレクションに入れて直列にする（#447）。
    /// `StateTransitionTests` は CIBA のコレクションに入っているので、クラスを分けた。
    ///
    /// **届かない受け口を登録した RP は、管理画面（`/Manage/AddSaml2OAuth2Data`）で登録する**（`RT-482.1` と同じ）。
    /// **管理画面で登録したクライアントは、行き先のアドレスを確かめない**（`OutboundUrlPolicy` は動的登録だけ。#426）ので、
    /// **閉じたポートのループバック**を受け口にできる（接続を断られ、すぐに失敗する）。
    /// </remarks>
    [Collection(BackChannelLogoutTests.LogoutBoxCollection)]
    public class StateTransitionBackChannelTests : TargetTestBase
    {
        /// <summary>届かない受け口（閉じたポートのループバック）</summary>
        private const string UnreachableUri = "https://localhost:9/rt483/backchannel_logout";

        /// <summary>届かない受け口を登録する RP の redirect_uri</summary>
        private const string RedirectUri = "https://rp.e2e.example/rt483/callback";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public StateTransitionBackChannelTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-483.9 一部の RP への伝達が失敗しても、ほかの RP に伝え、ログアウトは終わる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48309_一部のRPへの伝達が失敗してもほかのRPに伝える(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-483.9",
                    "**Back-Channel Logout で、受け口に届かない RP があっても、`/end_session` はログアウトを終え、受け口のある RP には `logout_token` を届ける**",
                    "**OP は、セッションに参加したすべての RP に伝える**（Back-Channel Logout 1.0 §2.6）。"
                    + "**1 つの RP が応答しない・断るときに、ほかの RP への伝達やログアウトそのものを止めない**"
                    + "（§2.8 は、RP の失敗を OP のログアウトの失敗にしないことを求める）。",
                    "OIDC Back-Channel Logout 1.0 §2.6・§2.8 / #483");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt4839_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string password = admin.Config.Get("TestUserPWD");

                //  **クライアント登録の画面は Admin 以上でなければ開かない。**
                HttpResponseMessage created = await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "Admin");

                Assert.True(created.StatusCode == HttpStatusCode.Found || created.StatusCode == HttpStatusCode.Redirect,
                    "前提: 利用者を作れること");

                r.Target("管理画面で登録した、届かない受け口（閉じたポート）の RP と、" + KnownClients.TestClient_26
                    + "（受け口あり）にトークンを出した後の GET /end_session");

                try
                {
                    using (IdPClient client = this.Client(targetKey))
                    {
                        await BackChannelLogoutTests.ClearBoxAsync(client, r);

                        Assert.True(await client.TrySignInAsync(name, password), "前提: サインインできること");

                        r.Step("(1) 届かない受け口を登録した RP を、管理画面で登録し、その RP にトークンを出す（先に台帳に載せる）");

                        (string ClientId, string ClientSecret) registered =
                            await ManageClientRegistration.RegisterWithSecretAsync(client, new Dictionary<string, string>()
                            {
                                { "RedirectUriCode", StateTransitionBackChannelTests.RedirectUri },
                                { "BackChannelLogoutUri", StateTransitionBackChannelTests.UnreachableUri }
                            });

                        Assert.False(string.IsNullOrEmpty(registered.ClientId), "前提: 管理画面でクライアントを登録できること");

                        ClientRegistration unreachable = new ClientRegistration()
                        {
                            ClientId = registered.ClientId,
                            ClientSecret = registered.ClientSecret,
                            RedirectUri = StateTransitionBackChannelTests.RedirectUri
                        };

                        string unreachableIdToken = await BackChannelLogoutTests.RunCodeFlowAsync(client, unreachable, "nonce-rt4839a");

                        Assert.False(string.IsNullOrEmpty(unreachableIdToken), "前提: 届かない RP に id_token が出ること");

                        r.Step("(2) 受け口のある " + KnownClients.TestClient_26 + " にもトークンを出す");

                        ClientRegistration notified = Flows.InjectedRegistration(client, KnownClients.TestClient_26);

                        string idToken = await BackChannelLogoutTests.RunCodeFlowAsync(client, notified, "nonce-rt4839b");

                        Assert.False(string.IsNullOrEmpty(idToken), "前提: " + KnownClients.TestClient_26 + " に id_token が出ること");

                        r.Step("(3) " + KnownClients.TestClient_26 + " の id_token_hint で /end_session を呼ぶ");

                        HttpResponseMessage res = await client.EndSessionAsync(idToken, null, null, null);

                        r.VerifyEqual("HTTP 302（ログアウトの応答を返す）", "302", ((int)res.StatusCode).ToString());

                        r.Verify("セッションが消えている", !await client.IsSessionAliveAsync(),
                            "サインインが要る画面が開けない", "サインインが要る画面が開けない");

                        r.Step("(4) 受け口のある RP に logout_token が届く（背景で送られるので待つ）");

                        List<string> tokens = await BackChannelLogoutTests.WaitForTokensAsync(client, 1);

                        r.VerifyEqual("届いた logout_token の数", "1", tokens.Count.ToString());

                        string aud = (tokens.Count == 0) ? "（届かない）" : BackChannelLogoutTests.ClaimOf(tokens[tokens.Count - 1], "aud");

                        r.VerifyEqual("届いた logout_token の aud は " + KnownClients.TestClient_26, notified.ClientId, aud);

                        r.Note("**送る順は、トークンを出した順と見て、届かない RP を先に出している**"
                            + "（送る側は直列に送る。`BackChannelLogout.SendAsync`）。**順は外から確かめていない。**");
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }
    }
}
