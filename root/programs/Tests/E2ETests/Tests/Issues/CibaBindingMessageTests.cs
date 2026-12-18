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
//* クラス名        ：CibaBindingMessageTests
//* クラス日本語名  ：CIBA の binding_message の制御文字（#523）と必須（#543）の回帰テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/12  玄人 幸道         新規作成（#523）
//*  2026/12/17  玄人 幸道         RT-543.1 を足した（fapi_ciba の登録は binding_message を求める。#543）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-523. **制御文字を含む `binding_message` の CIBA の要求（`/ciba_authz`）は、ストアによらず `invalid_binding_message`（400）で断る**（#523）。
    /// RT-543. **fapi_ciba の登録の要求は、`binding_message` が無い・空白だけなら `invalid_request`（400）で断る**（#543）。
    /// </summary>
    /// <remarks>
    /// **以前は PostgreSQL のストアだけ、NUL 文字で保管のところが 500 になっていた**（ほかのストアは受けて、通知に載せていた）。
    /// **確かめは要求を読むところ（利用者を引く前）で行う**ので、利用者の居ない `login_hint` で測る（端末の登録・プッシュ通知は要らない）。
    /// </remarks>
    public class CibaBindingMessageTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public CibaBindingMessageTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-523.1 制御文字を含む binding_message は invalid_binding_message で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT52301_制御文字を含むbinding_messageはinvalid_binding_messageで断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-523.1",
                    "/ciba_authz : NUL・改行（LF・CR）・タブ・DEL・C1 制御文字を含む binding_message は、ストアによらず invalid_binding_message（400）で断る。制御文字の無い binding_message（ASCII でない文字を含む）は、その理由では断らない",
                    "**binding_message は認証デバイスの画面と通知に出す平文**（CIBA Core §7.1 : a limited set of plain text characters）。"
                    + "**以前は PostgreSQL のストアだけ、NUL 文字で 500 になっていた。** 確かめは利用者を引く前なので、利用者の居ない login_hint で測る。",
                    "#523 / CIBA Core §7.1・§13");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("client_name=" + KnownClients.FapiCibaClient + " / login_hint=利用者の居ない値");

                const string noSuchUser = "e2e-523-no-such-user";

                r.Step("(1) 制御文字を含む binding_message");

                foreach (KeyValuePair<string, string> message in new Dictionary<string, string>()
                {
                    { "NUL", "a\u0000b" },
                    { "LF", "a\nb" },
                    { "CR", "a\rb" },
                    { "タブ", "a\tb" },
                    { "DEL", "a\u007Fb" },
                    { "C1 制御文字（U+0085）", "a\u0085b" }
                })
                {
                    JsonResponse res = await RequestAsync(client, reg, noSuchUser, message.Value);

                    r.VerifyEqual(message.Key + " : HTTP 400", "400", ((int)res.StatusCode).ToString());
                    r.VerifyEqual(message.Key + " : error", "invalid_binding_message", res.Error ?? "（無し）");
                }

                r.Step("(2) 対照：制御文字の無い binding_message（ASCII でない文字・空白を含む）");

                JsonResponse plain = await RequestAsync(client, reg, noSuchUser, "確認コード 一二三 ABC");

                r.Verify("invalid_binding_message で断らない（利用者が居ないので、ほかの理由で断る）",
                    plain.Error != "invalid_binding_message",
                    "invalid_binding_message でない", "HTTP " + (int)plain.StatusCode + " / error=" + (plain.Error ?? "（無し）"));

                r.Done();
            }
        }

        /// <summary>RT-543.1 fapi_ciba の登録の要求は、binding_message が無い・空白だけなら invalid_request で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT54301_fapi_cibaの要求はbinding_messageが無ければ断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-543.1",
                    "/ciba_authz : fapi_ciba の登録の要求は、binding_message が無い・空・空白だけなら invalid_request（400）で断る。binding_message の在る要求は、その理由では断らない",
                    "**FAPI-CIBA は、一意の認可の文脈を確かめるか、binding_message を求めることを、認可サーバに求める**（MPAS は文脈を確かめる手段を持たないので、binding_message を求める）。"
                    + "**以前は CIBA Core §7.1 の OPTIONAL のまま、無い要求も受けていた。** 確かめは利用者を引く前なので、利用者の居ない login_hint で測る。",
                    "FAPI-CIBA ID1 §5.2.2 / CIBA Core §13 / #543");

                ClientRegistration reg = Flows.Registration(client, KnownClients.FapiCibaClient);

                r.Target("client_name=" + KnownClients.FapiCibaClient + "（fapi_ciba）/ login_hint=利用者の居ない値");

                const string noSuchUser = "e2e-543-no-such-user";

                r.Step("(1) binding_message が無い・空・空白だけの要求");

                foreach (KeyValuePair<string, string> message in new Dictionary<string, string>()
                {
                    { "無い", null },
                    { "空", "" },
                    { "空白だけ", "   " }
                })
                {
                    JsonResponse res = await RequestAsync(client, reg, noSuchUser, message.Value);

                    r.VerifyEqual(message.Key + " : HTTP 400", "400", ((int)res.StatusCode).ToString());
                    r.Verify(message.Key + " : **invalid_request で、理由は binding_message が要ること**",
                        res.Error == "invalid_request" && (res.ErrorDescription ?? "").Contains("binding_message is required"),
                        "invalid_request / binding_message is required",
                        "HTTP " + (int)res.StatusCode + " / error=" + (res.Error ?? "（無し）") + " / " + (res.ErrorDescription ?? ""));
                }

                r.Step("(2) 対照：binding_message の在る要求");

                JsonResponse plain = await RequestAsync(client, reg, noSuchUser, "E2E-543");

                r.Verify("binding_message が要ることでは断らない（利用者が居ないので、ほかの理由で断る）",
                    !(plain.ErrorDescription ?? "").Contains("binding_message is required"),
                    "binding_message の理由でない",
                    "HTTP " + (int)plain.StatusCode + " / error=" + (plain.Error ?? "（無し）") + " / " + (plain.ErrorDescription ?? ""));

                r.Done();
            }
        }

        /// <summary>署名した要求で /ciba_authz に送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">CIBA のクライアント</param>
        /// <param name="loginHint">login_hint</param>
        /// <param name="bindingMessage">binding_message（null なら要求から取り除く。#543）</param>
        /// <returns>JsonResponse</returns>
        private static async Task<JsonResponse> RequestAsync(
            IdPClient client, ClientRegistration reg, string loginHint, string bindingMessage)
        {
            Dictionary<string, object> claims = new Dictionary<string, object>()
            {
                { "login_hint", loginHint }
            };

            if (bindingMessage == null)
            {
                claims[RequestObjectBuilder.RemoveClaim] = "binding_message";
            }
            else
            {
                claims["binding_message"] = bindingMessage;
            }

            return await client.CibaAuthorizeWithClientAssertionAsync(new Dictionary<string, string>()
            {
                { "request", await RequestObjectBuilder.CreateCibaAsync(client, reg.ClientId, claims) }
            }, reg.ClientId);
        }
    }
}
