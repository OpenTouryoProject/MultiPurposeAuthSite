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
//* クラス名        ：UnreadableInputScreenTests
//* クラス日本語名  ：RT-488 読めない入力で、画面を返す口（認可・ログアウト）が落ちない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規（#488）
//*  2026/12/11  玄人 幸道         RT-488.10 に、同意を記録する列の幅の scope（1024 文字・1025 文字）への同意を戻した（#524）
//*  2026/12/15  玄人 幸道         サインアウトするテストを、使い捨ての利用者（ThrowawayUser）で回すようにした（サインアウトが SecurityStamp を変えるため。#559）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-488. **読めない入力で、画面を返す口（`/authorize`・`/end_session`）が落ちない**（#488）。
    /// </summary>
    /// <remarks>
    /// **口 × 値の種類の表は `ANALYSIS-IdP.testcase.md` 2.4 節。**
    /// **画面を返す口は、正当な断りでもリダイレクトする**（RP へのエラー・サインインの画面）ので、
    /// **500 と、例外のエラー画面（`/Error/Index`）へのリダイレクトだけを落とす**（`UnreadableInput.SendScreenAsync`）。
    /// **受けてよいか（断るべきを受ける）は見ない。**
    /// </remarks>
    public class UnreadableInputScreenTests : TargetTestBase
    {
        /// <summary>NUL 文字</summary>
        private const string Nul = "a\u0000b";

        /// <summary>制御文字（NUL でないもの）</summary>
        private const string Control = "a\u0001\u001Fb";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UnreadableInputScreenTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-488.10 /authorize

        /// <summary>RT-488.10 /authorize は、読めない引数で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48810_authorizeは読めない引数で落ちない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-488.10",
                    "/authorize : 数でない・負・小数・桁の大きい max_age、配列・JSON でない claims、JWT でない・payload が JSON でない id_token_hint、NUL・制御文字の state・nonce・request_uri、同じ引数の 2 回、同意を記録する列の幅（1024 文字）ちょうどと 1 つ超える scope への同意で、500 にも例外のエラー画面にもならない",
                    "**読めない引数は、RP へのエラー（`invalid_request` など）か、エラーの画面で返す**（OIDC Core 1.0 §3.1.2.6）。"
                    + "**net48 版は例外をエラー画面（`/Error/Index`）へのリダイレクトにする**ので、それを落とす。受けてよいかは見ない。"
                    + "**サインイン済みで送る**（同意・コードの発行まで届かせる）。**長い scope は、同意の画面（`prompt=consent`）で同意まで進める**（同意を記録するところまで届かせる。#524）。",
                    "#488 / OIDC Core 1.0 §3.1.2.6 / RFC 6749 §4.1.2.1");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.MvcSample + "（response_type=code。サインイン済み）");

                r.Step("(1) 型・形の崩れた値");

                foreach (KeyValuePair<string, KeyValuePair<string, string>> value in new Dictionary<string, KeyValuePair<string, string>>()
                {
                    { "max_age が数でない", P("max_age", "abc") },
                    { "max_age が負", P("max_age", "-1") },
                    { "max_age が小数", P("max_age", "1.5") },
                    { "max_age が桁の大きい数", P("max_age", "99999999999999999999") },
                    { "claims が配列", P("claims", "[]") },
                    { "claims が JSON でない", P("claims", "{") },
                    { "claims が文字列の JSON", P("claims", "\"x\"") },
                    { "id_token_hint が JWT でない", P("id_token_hint", "not-a-jwt") },
                    { "id_token_hint の区切りが 2 つ", P("id_token_hint", "a.b") },
                    { "id_token_hint の payload が JSON でない", P("id_token_hint", Unsigned("not-json")) },
                    { "id_token_hint の payload が配列", P("id_token_hint", Unsigned("[1,2]")) },
                    { "prompt が知らない値", P("prompt", "e2e-unknown") }
                })
                {
                    await u.SendScreenAsync(value.Key, client.GetAsync(Url(reg, value.Value)));
                }

                r.Step("(2) NUL・制御文字");

                foreach (KeyValuePair<string, KeyValuePair<string, string>> value in new Dictionary<string, KeyValuePair<string, string>>()
                {
                    { "state に NUL", P("state", Nul) },
                    { "state に制御文字", P("state", Control) },
                    { "nonce に NUL", P("nonce", Nul) },
                    { "request_uri に NUL", P("request_uri", "urn:ietf:params:oauth:request_uri:" + Nul) },
                    { "response_type に NUL", P("response_type", Nul) },
                    { "redirect_uri に NUL", P("redirect_uri", reg.RedirectUri + Nul) }
                })
                {
                    await u.SendScreenAsync(value.Key, client.GetAsync(Url(reg, value.Value)));
                }

                r.Step("(3) 同じ引数を 2 回");

                await u.SendScreenAsync("response_type を 2 回", client.GetAsync(Url(reg, P("x", "y")) + "&response_type=token"));
                await u.SendScreenAsync("client_id を 2 回", client.GetAsync(Url(reg, P("x", "y")) + "&client_id=e2e-other-client"));

                r.Step("(4) 同意を記録する列（`ConsentGrant.Scopes`）の幅の scope で同意する");

                //  **同意の画面で同意まで進める**（`prompt=consent`。同意の記録が在っても画面を出す）。
                //    **以前は、DB のストアで、同意したところで 500 になっていた**（#524）。
                foreach (int length in new int[] { 1024, 1025 })
                {
                    string longScope = "openid " + new string('s', length - "openid ".Length);

                    u.AddScreen("scope が " + length + " 文字で同意",
                        await client.AuthorizeAndGrantAsync(Url(reg, P("scope", longScope)) + "&prompt=consent"));
                }

                u.Report("/authorize は、読めない引数で落ちない");
                r.Done();
            }
        }

        #endregion

        #region RT-488.11 /end_session

        /// <summary>RT-488.11 /end_session は、読めない引数で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48811_end_sessionは読めない引数で落ちない(string targetKey)
        {
            // **サインアウトするので、使い捨ての利用者で回す**（サインアウトは SecurityStamp を変え、共有のテスト利用者のほかのセッションを終える。#559）。
            await using ThrowawayUser logoutUser = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_logout_");

            using (IdPClient client = await this.SignedInClientAsync(targetKey, logoutUser.UserName))
            {
                TestReport r = this.Report("RT-488.11",
                    "/end_session : JWT でない・payload が JSON でない・payload が配列の id_token_hint、id_token_hint の 2 回、NUL の state・client_id、2000 文字・2001 文字の post_logout_redirect_uri で、500 にも例外のエラー画面にもならない",
                    "**読めない id_token_hint・登録の無い post_logout_redirect_uri は、エラーの画面か、RP へ戻さずに終える**（RP-Initiated Logout 1.0 §2・§3）。"
                    + "**`post_logout_redirect_uri` の登録の列は 2000 文字**（`Saml2OAuth2Data`）なので、その境界の長さも送る。受けてよいかは見ない。",
                    "#488 / RP-Initiated Logout 1.0 §2 / RP-Initiated Logout 1.0 §3");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);
                UnreadableInput u = new UnreadableInput(r, client.Target);

                r.Target("client_name=" + KnownClients.MvcSample + "（サインイン済み。GET /end_session）");

                foreach (KeyValuePair<string, string> query in new Dictionary<string, string>()
                {
                    { "id_token_hint が JWT でない", "id_token_hint=not-a-jwt" },
                    { "id_token_hint の payload が JSON でない", "id_token_hint=" + Uri.EscapeDataString(Unsigned("not-json")) },
                    { "id_token_hint の payload が配列", "id_token_hint=" + Uri.EscapeDataString(Unsigned("[1,2]")) },
                    { "id_token_hint を 2 回", "id_token_hint=a.b.c&id_token_hint=d.e.f" },
                    { "state に NUL", "client_id=" + Uri.EscapeDataString(reg.ClientId) + "&state=" + Uri.EscapeDataString(Nul) },
                    { "client_id に NUL", "client_id=" + Uri.EscapeDataString(Nul) },
                    { "post_logout_redirect_uri が 2000 文字", "client_id=" + Uri.EscapeDataString(reg.ClientId) + "&post_logout_redirect_uri=" + Uri.EscapeDataString(UriOfLength(2000)) },
                    { "post_logout_redirect_uri が 2001 文字", "client_id=" + Uri.EscapeDataString(reg.ClientId) + "&post_logout_redirect_uri=" + Uri.EscapeDataString(UriOfLength(2001)) }
                })
                {
                    await u.SendScreenAsync(query.Key, client.GetAsync("/end_session?" + query.Value));
                }

                u.Report("/end_session は、読めない引数で落ちない");
                r.Done();
            }
        }

        #endregion

        #region 部品

        /// <summary>組を作る</summary>
        /// <param name="name">名前</param>
        /// <param name="value">値</param>
        /// <returns>組</returns>
        private static KeyValuePair<string, string> P(string name, string value)
        {
            return new KeyValuePair<string, string>(name, value);
        }

        /// <summary>認可要求の URL（1 つの引数だけを変える）</summary>
        /// <param name="reg">登録</param>
        /// <param name="change">変える引数（既定に無い名前なら足す）</param>
        /// <returns>URL（パスとクエリ）</returns>
        private static string Url(ClientRegistration reg, KeyValuePair<string, string> change)
        {
            Dictionary<string, string> q = new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", reg.RedirectUri },
                { "scope", "openid" },
                { "state", "e2e-state-488" },
                { "nonce", "e2e-nonce-488" }
            };

            q[change.Key] = change.Value;

            StringBuilder sb = new StringBuilder("/authorize?");
            bool first = true;

            foreach (KeyValuePair<string, string> p in q)
            {
                sb.Append(first ? "" : "&").Append(Uri.EscapeDataString(p.Key)).Append('=').Append(Uri.EscapeDataString(p.Value));
                first = false;
            }

            return sb.ToString();
        }

        /// <summary>署名の合わない JWT（payload を指定する。**読み口が payload を読む前に署名で落ちないか**を測る）</summary>
        /// <param name="payload">payload の文字列</param>
        /// <returns>JWT の形の文字列</returns>
        internal static string Unsigned(string payload)
        {
            return Base64Url.Encode(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\",\"typ\":\"JWT\"}"))
                + "." + Base64Url.Encode(Encoding.UTF8.GetBytes(payload))
                + "." + Base64Url.Encode(new byte[] { 1, 2, 3, 4 });
        }

        /// <summary>指定の長さの https の URL</summary>
        /// <param name="length">文字数</param>
        /// <returns>URL</returns>
        private static string UriOfLength(int length)
        {
            const string head = "https://localhost/e2e488/";
            return head + new string('a', length - head.Length);
        }

        #endregion
    }
}
