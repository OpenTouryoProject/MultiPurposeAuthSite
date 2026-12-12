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
//* クラス名        ：UnreadableInputTests
//* クラス日本語名  ：RT-488 読めない入力で、JSON を返す口が落ちない・形が崩れない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規（#488）
//*  2026/12/11  玄人 幸道         RT-488.5 に、保管の列の幅を 1 つ超える scope と 70000 文字の scope を戻した（#521）
//*  2026/12/12  玄人 幸道         RT-488.9 に、/SetDeviceToken・/ciba_result の 70000 文字を戻し、既定の利用者の行を書くテストの組（DeviceCollection）に入れた（#522）
//*  2026/12/12  玄人 幸道         RT-488.4 に、NUL の binding_message を戻した（#523）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-488. **読めない入力**（型の違う値・形の崩れた値・文字・長さ・数）で、**JSON を返す口が落ちない・形が崩れない**（#488）。
    /// </summary>
    /// <remarks>
    /// **口 × 値の種類の表は `ANALYSIS-IdP.testcase.md` 2.4 節**。このクラスは、その表の「口の引数」の行のうち、JSON を返す口を受け持つ
    /// （動的登録は `ClientRegistrationTests` の `RT-488.7`。登録の足場がそちらに在るため）。
    /// **判定は `UnreadableInput`**（500 にならない・リダイレクトにならない・断るならエラー応答の形）。
    /// **受けてよいか（断るべきを受ける）は見ない。**
    /// **`RT-488.9` は既定の利用者の行（`DeviceToken`）を書く**ので、同じ行を書くテスト（CIBA の宛先を確かめる `EX-8.*` など）と並べて走らせない（#522。
    /// 70000 文字の値を戻して長くなり、net48 版で `EX-8.2` の宛先が書き換わった）。
    /// </remarks>
    [Collection(CibaTests.DeviceCollection)]
    public class UnreadableInputTests : TargetTestBase
    {
        /// <summary>NUL 文字</summary>
        private const string Nul = "a\u0000b";

        /// <summary>制御文字（NUL でないもの）</summary>
        private const string Control = "a\u0001\u001Fb";

        /// <summary>本文に送る、とても長い値の文字数（`RequestObjectMaxLength` の既定 65536 を超え、サーバの上限の下。#488 の人の決め）</summary>
        private const int VeryLong = 70000;

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UnreadableInputTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-488.1 /token

        /// <summary>RT-488.1 /token は、読めない入力で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48801_tokenは読めない入力で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.1",
                    "/token : 崩れた Basic 認証のヘッダ・NUL と制御文字の値・70000 文字の値・同じ引数の 2 回で、500 にもリダイレクトにもならず、エラー応答の形で返す",
                    "**読めない入力は、要求の誤り（400）かクライアント認証の誤り（401）として返す。**"
                    + "**net48 版は例外をエラー画面への 302 にする**ので、リダイレクトも落とす。受けてよいかは見ない。",
                    "#488 / RFC 6749 §5.2 / RFC 6749 §2.3.1 / RFC 6749 §3.2");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.MvcSample + "（client_secret_post。Basic のヘッダの行だけヘッダで送る）");

                r.Step("(1) 形の崩れた Basic 認証のヘッダ");

                foreach (KeyValuePair<string, string> header in new Dictionary<string, string>()
                {
                    { "Basic が base64 でない", "Basic !!!not-base64!!!" },
                    { "Basic に : が無い", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("no-colon")) },
                    { "Basic の値が無い", "Basic" }
                })
                {
                    await u.SendAsync(header.Key, client.SendRawAsync(HttpMethod.Post, "/token",
                        new FormUrlEncodedContent(new Dictionary<string, string>()
                        {
                            { "grant_type", "client_credentials" }, { "scope", "openid" }
                        }), header.Value));
                }

                r.Step("(2) NUL・制御文字の値");

                foreach (KeyValuePair<string, Dictionary<string, string>> form in new Dictionary<string, Dictionary<string, string>>()
                {
                    { "code に NUL", Form(reg, "authorization_code", "code", Nul) },
                    { "code に制御文字", Form(reg, "authorization_code", "code", Control) },
                    { "code_verifier に NUL", With(Form(reg, "authorization_code", "code", "e2e-no-such-code"), "code_verifier", Nul) },
                    { "refresh_token に NUL", Form(reg, "refresh_token", "refresh_token", Nul) },
                    { "device_code に NUL", Form(reg, "urn:ietf:params:oauth:grant-type:device_code", "device_code", Nul) },
                    { "auth_req_id に NUL", Form(reg, "urn:openid:params:grant-type:ciba", "auth_req_id", Nul) },
                    { "scope に NUL", Form(reg, "client_credentials", "scope", Nul) },
                    { "grant_type に NUL", Form(reg, Nul, "scope", "openid") },
                    { "client_id に NUL", With(Form(reg, "client_credentials", "scope", "openid"), "client_id", Nul) }
                })
                {
                    await u.SendAsync(form.Key, client.PostFormAsync("/token", form.Value));
                }

                r.Step("(3) 本文に 70000 文字の値");

                await u.SendAsync("code に 70000 文字", client.PostFormAsync("/token",
                    Form(reg, "authorization_code", "code", new string('a', VeryLong))));

                r.Step("(4) 同じ引数を 2 回");

                await u.SendAsync("grant_type を 2 回", client.PostFormAsync("/token", Pairs(reg,
                    new KeyValuePair<string, string>("grant_type", "client_credentials"),
                    new KeyValuePair<string, string>("grant_type", "password"),
                    new KeyValuePair<string, string>("scope", "openid"))));

                await u.SendAsync("code を 2 回", client.PostFormAsync("/token", Pairs(reg,
                    new KeyValuePair<string, string>("grant_type", "authorization_code"),
                    new KeyValuePair<string, string>("code", "e2e-no-such-code-1"),
                    new KeyValuePair<string, string>("code", "e2e-no-such-code-2"),
                    new KeyValuePair<string, string>("redirect_uri", reg.RedirectUri))));

                u.Report("/token は、読めない入力で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.2 /revoke・/introspect

        /// <summary>RT-488.2 /revoke・/introspect は、読めない入力で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48802_revokeとintrospectは読めない入力で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.2",
                    "/revoke・/introspect : NUL・制御文字の token、同じ token の 2 回、70000 文字の token で、500 にもリダイレクトにもならない",
                    "**知らない・読めない token は、失効では 200（RFC 7009 §2.2）、照会では active=false か要求の誤り**として返す。受けてよいかは見ない。",
                    "#488 / RFC 7009 §2.2・§2.2.1 / RFC 7662 §2.2・§2.3");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.MvcSample);

                foreach (string path in new string[] { "/revoke", "/introspect" })
                {
                    r.Step(path);

                    foreach (KeyValuePair<string, string> token in new Dictionary<string, string>()
                    {
                        { "token に NUL", Nul },
                        { "token に制御文字", Control },
                        { "token に 70000 文字", new string('a', VeryLong) }
                    })
                    {
                        await u.SendAsync(path + " " + token.Key, client.PostFormAsync(path, new Dictionary<string, string>()
                        {
                            { "token", token.Value },
                            { "token_type_hint", "refresh_token" },
                            { "client_id", reg.ClientId }, { "client_secret", reg.ClientSecret }
                        }));
                    }

                    await u.SendAsync(path + " token_type_hint に NUL", client.PostFormAsync(path, new Dictionary<string, string>()
                    {
                        { "token", "e2e-no-such-token" },
                        { "token_type_hint", Nul },
                        { "client_id", reg.ClientId }, { "client_secret", reg.ClientSecret }
                    }));

                    await u.SendAsync(path + " token を 2 回", client.PostFormAsync(path, Pairs(reg,
                        new KeyValuePair<string, string>("token", "e2e-no-such-token-1"),
                        new KeyValuePair<string, string>("token", "e2e-no-such-token-2"))));
                }

                u.Report("/revoke・/introspect は、読めない入力で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.3 /ciba_authz（要求の確かめ）

        /// <summary>RT-488.3 /ciba_authz は、読めない要求で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48803_ciba_authzは読めない要求で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.3",
                    "/ciba_authz : 数でない・小数・桁の大きい requested_expiry、NUL の binding_message、request の 2 回、70000 文字の request で、500 にもリダイレクトにもならない",
                    "**`requested_expiry` は正の整数**（署名した要求では、JSON の文字列か数）。**読めない値は要求の誤りとして返す。**"
                    + "利用者は居ない（login_hint は既定の値）ので、確かめを抜けたら `unknown_user_id` になる。受けてよいかは見ない。",
                    "#488 / CIBA Core §7.1 / CIBA Core §7.1.1 / CIBA Core §13");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);
                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.FapiCibaClient + "（fapi_ciba。要求は ES256 で署名し、request で送る）");

                r.Step("(1) requested_expiry の型");

                foreach (KeyValuePair<string, object> expiry in new Dictionary<string, object>()
                {
                    { "requested_expiry が数でない文字列", "abc" },
                    { "requested_expiry が小数", 1.5 },
                    { "requested_expiry が桁の大きい数", 99999999999999999999.0 },
                    { "requested_expiry が桁の大きい数の文字列", "99999999999999999999" },
                    { "requested_expiry が負", -1 }
                })
                {
                    u.Add(expiry.Key, await client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
                    {
                        { "request", await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId,
                            new Dictionary<string, object>() { { "requested_expiry", expiry.Value } }) }
                    }, reg.ClientId));
                }

                r.Step("(2) NUL・制御文字の値");

                foreach (KeyValuePair<string, string> claim in new Dictionary<string, string>()
                {
                    { "binding_message に NUL", "binding_message" },
                    { "login_hint に NUL", "login_hint" },
                    { "client_notification_token に NUL", "client_notification_token" }
                })
                {
                    u.Add(claim.Key, await client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
                    {
                        { "request", await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId,
                            new Dictionary<string, object>() { { claim.Value, Nul } }) }
                    }, reg.ClientId));
                }

                r.Step("(3) 形の崩れた request・70000 文字の request");

                u.Add("request が JWT でない", await client.CibaAuthorizeWithClientAssertionAsync(
                    new Dictionary<string, string>() { { "request", "not-a-jwt" } }, reg.ClientId));

                u.Add("request に NUL", await client.CibaAuthorizeWithClientAssertionAsync(
                    new Dictionary<string, string>() { { "request", Nul } }, reg.ClientId));

                u.Add("request が 70000 文字", await client.CibaAuthorizeWithClientAssertionAsync(
                    new Dictionary<string, string>() { { "request", new string('a', VeryLong) } }, reg.ClientId));

                r.Step("(4) request を 2 回");

                string first = await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId, new Dictionary<string, object>());
                string second = await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId, new Dictionary<string, object>());

                await u.SendAsync("request を 2 回", client.PostFormAsync("/ciba_authz", new List<KeyValuePair<string, string>>()
                {
                    new KeyValuePair<string, string>("request", first),
                    new KeyValuePair<string, string>("request", second),
                    new KeyValuePair<string, string>("client_assertion_type", IdPClient.JwtBearerClientAssertionType),
                    new KeyValuePair<string, string>("client_assertion", client.ClientAssertion(reg.ClientId, "ES256"))
                }));

                u.Report("/ciba_authz は、読めない要求で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.4 /ciba_authz（保管）

        /// <summary>RT-488.4 /ciba_authz は、列の幅の境界の client_notification_token・同じ値の 2 回でも落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48804_ciba_authzは列の幅の境界でも落ちない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-488.4",
                    "/ciba_authz : 保管まで届く要求で、client_notification_token の 800 文字（列の幅）・801 文字・1024 文字（仕様の上限）、同じ client_notification_token の 2 回、NUL・制御文字・ASCII でない binding_message で、500 にもリダイレクトにもならない",
                    "**`client_notification_token` は 1024 文字まで**（CIBA Core §7.1 の MUST NOT exceed）。**保管の列（`CibaData.ClientNotificationToken`）は 3 方言とも 800 文字**なので、"
                    + "その境界で DB に書けるか・断るかを見る（`mem` には列の幅が無い）。受けてよいかは見ない。"
                    + "**利用者は居て、端末を登録している**（要求の確かめを抜け、保管まで届く）。",
                    "#488 / CIBA Core §7.1");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("client_name=" + KnownClients.FapiCibaClient + " / login_hint=" + TestEnv.TestUserName(targetKey)
                    + "（端末は登録する。プッシュ通知は送信箱で置き換える）");

                r.Step("(0) 前提：端末を登録する");

                await CibaTests.RegisterDeviceAsync(r, client);

                UnreadableInput u = new UnreadableInput(r, client.Target);
                string loginHint = TestEnv.TestUserName(targetKey);

                r.Step("(1) client_notification_token の長さ");

                List<string> accepted = new List<string>();

                foreach (int length in new int[] { 800, 801, 1024 })
                {
                    //  **既定の値と重ならない、乱数を先頭に置く**（列に一意の制約がある）。
                    string token = (Guid.NewGuid().ToString("N") + new string('a', length)).Substring(0, length);

                    JsonResponse res = await client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
                    {
                        { "request", await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId,
                            new Dictionary<string, object>()
                            {
                                { "login_hint", loginHint },
                                { "client_notification_token", token }
                            }) }
                    }, reg.ClientId);

                    u.Add("client_notification_token が " + length + " 文字", res);
                    accepted.Add(length + " 文字=" + (int)res.StatusCode);
                }

                r.Observe("保管まで届いたか（200 なら保管した）", string.Join(" / ", accepted));

                r.Step("(2) 同じ client_notification_token を 2 回");

                string same = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");

                for (int i = 1; i <= 2; i++)
                {
                    u.Add("同じ client_notification_token の " + i + " 回目", await client.CibaAuthorizeWithClientAssertionAsync(
                        new Dictionary<string, string>()
                        {
                            { "request", await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId,
                                new Dictionary<string, object>()
                                {
                                    { "login_hint", loginHint },
                                    { "client_notification_token", same }
                                }) }
                        }, reg.ClientId));
                }

                r.Step("(3) binding_message の文字");

                foreach (KeyValuePair<string, string> message in new Dictionary<string, string>()
                {
                    //  **NUL は、以前は PostgreSQL のストアで 500 になっていた**（#523。今は制御文字として断る）。
                    { "binding_message に NUL", Nul },
                    { "binding_message に制御文字", Control },
                    { "binding_message に ASCII でない文字", "確認コード 一二三" }
                })
                {
                    u.Add(message.Key, await client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
                    {
                        { "request", await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId,
                            new Dictionary<string, object>()
                            {
                                { "login_hint", loginHint },
                                { "binding_message", message.Value }
                            }) }
                    }, reg.ClientId));
                }

                u.Report("/ciba_authz は、保管まで届く読めない要求で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.5 /device_authz

        /// <summary>RT-488.5 /device_authz は、読めない入力で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48805_device_authzは読めない入力で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.DeviceClient);

                //  **scope は client_id と組の JSON（`{"client_id":"…","scope":"…"}`）で `DeviceAuthZData.TempData` に入る。**
                //    **列の幅は 3 方言とも 256 文字**なので、JSON がちょうど 256 文字・257 文字になる scope を作る。
                int fixedPart = "{\"client_id\":\"\",\"scope\":\"\"}".Length + reg.ClientId.Length;
                int atWidth = 256 - fixedPart;

                TestReport r = this.Report("RT-488.5",
                    "/device_authz : NUL・制御文字の scope、保管の列の幅（`DeviceAuthZData.TempData` の 256 文字）ちょうど・1 つ超える長さ・70000 文字の scope、scope の 2 回で、500 にもリダイレクトにもならない",
                    "**scope は client_id と組の JSON で保管の列（3 方言とも 256 文字）に入る**（発行する scope だけを入れる。#521）。その幅ちょうどと、そのまま保管すれば 1 つ超える長さ（絞った後は収まる）で、DB のストアでも 500 にならないことを見る（`mem` には列の幅が無い）。受けてよいかは見ない。",
                    "#488 / RFC 8628 §3.1・§3.2 / RFC 6749 §5.2");

                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.DeviceClient + "（client_secret なし）");

                List<string> stored = new List<string>();

                foreach (KeyValuePair<string, string> scope in new Dictionary<string, string>()
                {
                    { "scope に NUL", Nul },
                    { "scope に制御文字", Control },
                    { "scope が列の幅ちょうど（JSON で 256 文字）", new string('a', atWidth) },
                    //  **以前は、DB のストアで 500 になっていた**（#521。今は発行する scope だけを保管する）。
                    { "scope が列の幅を 1 つ超える（JSON で 257 文字）", new string('a', atWidth + 1) },
                    { "scope が 70000 文字", new string('a', 70000) }
                })
                {
                    JsonResponse res = await client.DeviceAuthorizationAsync(new Dictionary<string, string>()
                    {
                        { "client_id", reg.ClientId },
                        { "scope", scope.Value }
                    });

                    u.Add(scope.Key, res);
                    stored.Add(scope.Key + "=" + (int)res.StatusCode);
                }

                r.Observe("保管まで届いたか（200 なら保管した）", string.Join(" / ", stored));

                await u.SendAsync("scope を 2 回", client.PostFormAsync("/device_authz", new List<KeyValuePair<string, string>>()
                {
                    new KeyValuePair<string, string>("client_id", reg.ClientId),
                    new KeyValuePair<string, string>("scope", "openid"),
                    new KeyValuePair<string, string>("scope", "email")
                }));

                await u.SendAsync("client_id に NUL", client.PostFormAsync("/device_authz", new Dictionary<string, string>()
                {
                    { "client_id", Nul },
                    { "scope", "openid" }
                }));

                u.Report("/device_authz は、読めない入力で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.6 /par

        /// <summary>RT-488.6 /par は、読めない入力で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48806_parは読めない入力で落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.6",
                    "/par : NUL・制御文字の state・nonce・redirect_uri・scope、response_type の 2 回、redirect_uri の 2 回で、500 にもリダイレクトにもならない",
                    "**PAR の誤りは、トークン エンドポイントと同じ形で返す**（RFC 9126 §2.3）。"
                    + "**預かった値は、後で `/authorize` が読む**（読む側は、認可の口の `RT-488.*` が受け持つ）。受けてよいかは見ない。",
                    "#488 / RFC 9126 §2.3");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.MvcSample + "（client_secret_post）");

                r.Step("(1) NUL・制御文字の値");

                foreach (KeyValuePair<string, KeyValuePair<string, string>> value in new Dictionary<string, KeyValuePair<string, string>>()
                {
                    { "state に NUL", new KeyValuePair<string, string>("state", Nul) },
                    { "nonce に制御文字", new KeyValuePair<string, string>("nonce", Control) },
                    { "redirect_uri に NUL", new KeyValuePair<string, string>("redirect_uri", reg.RedirectUri + Nul) },
                    { "scope に NUL", new KeyValuePair<string, string>("scope", "openid " + Nul) },
                    { "response_type に NUL", new KeyValuePair<string, string>("response_type", Nul) },
                    { "code_challenge に NUL", new KeyValuePair<string, string>("code_challenge", Nul) }
                })
                {
                    Dictionary<string, string> form = ParForm(reg);
                    form[value.Value.Key] = value.Value.Value;

                    await u.SendAsync(value.Key, client.PostFormAsync("/par", form));
                }

                r.Step("(2) 同じ引数を 2 回");

                foreach (KeyValuePair<string, string[]> twice in new Dictionary<string, string[]>()
                {
                    { "response_type を 2 回", new string[] { "response_type", "code", "token" } },
                    { "redirect_uri を 2 回", new string[] { "redirect_uri", reg.RedirectUri, reg.RedirectUri + "/other" } }
                })
                {
                    List<KeyValuePair<string, string>> pairs = new List<KeyValuePair<string, string>>();

                    foreach (KeyValuePair<string, string> p in ParForm(reg))
                    {
                        if (p.Key != twice.Value[0])
                        {
                            pairs.Add(p);
                        }
                    }

                    pairs.Add(new KeyValuePair<string, string>(twice.Value[0], twice.Value[1]));
                    pairs.Add(new KeyValuePair<string, string>(twice.Value[0], twice.Value[2]));

                    await u.SendAsync(twice.Key, client.PostFormAsync("/par", pairs));
                }

                u.Report("/par は、読めない入力で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.8 /userinfo

        /// <summary>RT-488.8 /userinfo は、形の崩れた Authorization ヘッダで落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48808_userinfoは崩れたヘッダで落ちない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.8",
                    "/userinfo : 値の無い Bearer・空白が 2 つ・JWT でない値・区切りが 2 つの値・知らない方式の Authorization ヘッダで、500 にもリダイレクトにもならず、401 と WWW-Authenticate（またはエラー応答）で返す",
                    "**トークンの無い・読めない要求は、`invalid_token` などで断る**（RFC 6750 §3.1）。受けてよいかは見ない。"
                    + "**ASCII でないヘッダの値は測らない**（テストの HttpClient が送れない）。",
                    "#488 / RFC 6750 §3.1");

                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("GET /userinfo（Authorization ヘッダだけを変える）");

                foreach (KeyValuePair<string, string> header in new Dictionary<string, string>()
                {
                    { "Bearer だけ", "Bearer" },
                    { "Bearer の後の空白が 2 つ", "Bearer  e2e-token" },
                    { "JWT でない値", "Bearer not-a-jwt" },
                    { "区切りが 2 つの値", "Bearer a.b" },
                    { "base64url でない部分", "Bearer !!!.!!!.!!!" },
                    { "知らない方式", "Unknown e2e-token" },
                    { "DPoP の証明の無い DPoP", "DPoP e2e-token" }
                })
                {
                    u.Add(header.Key, await client.UserInfoWithAuthorizationAsync(header.Value));
                }

                u.Report("/userinfo は、崩れたヘッダで落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.9 通知の受け口

        /// <summary>RT-488.9 通知の受け口（/SetDeviceToken・/ciba_result・/2fa_result）は、読めない入力で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48809_通知の受け口は読めない入力で落ちない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                FcmOutbox.SkipIfUnavailable(client.Target);

                TestReport r = this.Report("RT-488.9",
                    "/SetDeviceToken・/ciba_result・/2fa_result : 必須の値が無い・NUL・70000 文字・同じ値の 2 回で、500 にもリダイレクトにもならない",
                    "**認証デバイスのトークンを付けて、受け口の読み取りまで届かせる。**"
                    + "**応答の形は MPAS 独自**（本文 OK・NG、パラメタの不備は 400）なので、エラー応答の形は求めない。受けてよいかは見ない。",
                    "#488");

                r.Target("認証デバイスのクライアントで取った利用者のトークン（端末を登録する）");

                r.Step("(0) 前提：端末を登録する");

                (string AccessToken, string DeviceToken) device = await CibaTests.RegisterDeviceAsync(r, client);
                string bearer = "Bearer " + device.AccessToken;

                UnreadableInput u = new UnreadableInput(r, client.Target);

                foreach (KeyValuePair<string, string[]> endpoint in new Dictionary<string, string[]>()
                {
                    { "/SetDeviceToken", new string[] { "device_token" } },
                    { "/ciba_result", new string[] { "auth_req_id", "result" } },
                    { "/2fa_result", new string[] { "code" } }
                })
                {
                    r.Step(endpoint.Key);

                    string first = endpoint.Value[0];

                    await u.SendAsync(endpoint.Key + " 値が無い", client.SendRawAsync(HttpMethod.Post, endpoint.Key,
                        new FormUrlEncodedContent(new Dictionary<string, string>()), bearer), false);

                    Dictionary<string, string> values = new Dictionary<string, string>()
                    {
                        { first + " に NUL", Nul },
                        //  **`/SetDeviceToken`・`/ciba_result` は、以前は Oracle・PostgreSQL のストアで 500 になっていた**（#522）。
                        { first + " に 70000 文字", new string('a', VeryLong) }
                    };

                    foreach (KeyValuePair<string, string> value in values)
                    {
                        List<KeyValuePair<string, string>> pairs = new List<KeyValuePair<string, string>>()
                        {
                            new KeyValuePair<string, string>(first, value.Value)
                        };

                        if (endpoint.Value.Length > 1)
                        {
                            pairs.Add(new KeyValuePair<string, string>(endpoint.Value[1], "false"));
                        }

                        await u.SendAsync(endpoint.Key + " " + value.Key, client.SendRawAsync(HttpMethod.Post, endpoint.Key,
                            new FormUrlEncodedContent(pairs), bearer), false);
                    }

                    if (endpoint.Value.Length > 1)
                    {
                        await u.SendAsync(endpoint.Key + " " + endpoint.Value[1] + " が真偽でない", client.SendRawAsync(HttpMethod.Post, endpoint.Key,
                            new FormUrlEncodedContent(new Dictionary<string, string>()
                            {
                                { first, "e2e-no-such-value" },
                                { endpoint.Value[1], Nul }
                            }), bearer), false);
                    }

                    await u.SendAsync(endpoint.Key + " " + first + " を 2 回", client.SendRawAsync(HttpMethod.Post, endpoint.Key,
                        new FormUrlEncodedContent(new List<KeyValuePair<string, string>>()
                        {
                            new KeyValuePair<string, string>(first, "e2e-value-1"),
                            new KeyValuePair<string, string>(first, "e2e-value-2")
                        }), bearer), false);
                }

                u.Report("通知の受け口は、読めない入力で落ちない");
                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>クライアント認証（client_secret_post）を付けた、トークン要求のフォーム</summary>
        /// <param name="reg">登録</param>
        /// <param name="grantType">grant_type</param>
        /// <param name="name">変える引数の名前</param>
        /// <param name="value">その値</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> Form(ClientRegistration reg, string grantType, string name, string value)
        {
            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "grant_type", grantType },
                { "redirect_uri", reg.RedirectUri },
                { "client_id", reg.ClientId },
                { "client_secret", reg.ClientSecret }
            };

            form[name] = value;
            return form;
        }

        /// <summary>フォームの値を 1 つ足す（書き換える）</summary>
        /// <param name="form">フォーム</param>
        /// <param name="name">名前</param>
        /// <param name="value">値</param>
        /// <returns>同じフォーム</returns>
        private static Dictionary<string, string> With(Dictionary<string, string> form, string name, string value)
        {
            form[name] = value;
            return form;
        }

        /// <summary>同じ名前を並べられるフォーム（クライアント認証を最後に足す）</summary>
        /// <param name="reg">登録</param>
        /// <param name="pairs">組</param>
        /// <returns>組の並び</returns>
        private static List<KeyValuePair<string, string>> Pairs(ClientRegistration reg, params KeyValuePair<string, string>[] pairs)
        {
            List<KeyValuePair<string, string>> list = new List<KeyValuePair<string, string>>(pairs);
            list.Add(new KeyValuePair<string, string>("client_id", reg.ClientId));
            list.Add(new KeyValuePair<string, string>("client_secret", reg.ClientSecret));
            return list;
        }

        /// <summary>PAR の、正しいフォーム（client_secret_post）</summary>
        /// <param name="reg">登録</param>
        /// <returns>フォーム</returns>
        private static Dictionary<string, string> ParForm(ClientRegistration reg)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "client_secret", reg.ClientSecret },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid" },
                { "state", "e2e-state" },
                { "nonce", "e2e-nonce" }
            };
        }

        #endregion
    }
}
