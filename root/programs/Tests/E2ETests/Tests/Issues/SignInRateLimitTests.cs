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
//* クラス名        ：SignInRateLimitTests
//* クラス日本語名  ：RT-569.1 サインインの画面の、送信元ごとのレート制限
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#569）
//*  2026/12/19  玄人 幸道         RT-569.1 に、同じアクションに届く別のパス（/Account/Login/569・大文字小文字の違い）も上限に掛かることを足した（#569。別モデルのレビュー）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-569.1 **サインインの画面の POST を、送信元ごとに数えて断る**（#569）。
    /// </summary>
    /// <remarks>
    /// **以前は、サインインの画面は口ごとのレート制限の対象外で、送信元ごとの上限が無かった。**
    /// **利用者ごとのロックアウトだけでは、多くの利用者に少しずつ試す攻撃（パスワード スプレー）と、**
    /// **ほかの利用者を次々にロックアウトさせる攻撃を止められない**（OWASP ASVS 5.0.0 6.3.1）。
    ///
    /// **通しでは 0（制限しない）で回す**（全ケースが同じ送信元で、サインインは多くのケースが行う。`test.ps1`）。
    /// **測るときは、上限を入れて単独で回す**：
    ///
    ///     $env:RateLimitSignInPerIpPermits = '5'
    ///     .\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~SignInRateLimitTests"
    /// </remarks>
    public class SignInRateLimitTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SignInRateLimitTests(ITestOutputHelper output) : base(output) { }

        /// <summary>RT-569.1 サインインの画面の POST は、送信元ごとの上限を超えると 429 になる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT56901_サインインの送信元ごとの上限を超えると429(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                int permits = SignInRateLimitTests.SettingOf(client, "RateLimitSignInPerIpPermits", 0);
                int window = SignInRateLimitTests.SettingOf(client, "RateLimitWindowSeconds", 60);

                Skip.If(permits <= 0,
                    "RateLimitSignInPerIpPermits が 0（制限しない配備）です。"
                    + "既定の通しは、全ケースが同じ送信元になるため 0 で回しています。");
                Skip.If(200 < permits,
                    "RateLimitSignInPerIpPermits が " + permits + " 回で、叩き切るには多すぎます。");
                Skip.If(30 < window,
                    "RateLimitWindowSeconds が " + window + " 秒で、待つには長すぎます。");

                TestReport r = this.Report("RT-569.1",
                    "サインインの画面の POST は、送信元ごとの上限を超えると 429（Retry-After）になる",
                    "**以前は、サインインの画面に送信元ごとの上限が無く、**"
                    + "**利用者ごとのロックアウトに掛からないように、多くの利用者に少しずつ試せた**（パスワード スプレー）。"
                    + "**ほかの利用者を次々にロックアウトさせることもできた。**"
                    + "**画面を開く GET は数えない。**",
                    "OWASP ASVS 5.0.0 6.3.1 / RFC 6585 §4（429 Too Many Requests）/ #569");

                r.Target("POST /Account/Login（居ない利用者名。上限 " + permits + " 回 / " + window + " 秒）");

                r.Step("(1) 居ない利用者名で、上限を超えるまでサインインを送る（利用者をロックアウトさせないため）");

                //  **窓は時計に揃っている**ので、**途中で窓が変わると回数は 0 に戻る**（#325）。
                //    **上限の 2 倍 ＋ 10 回まで送る**（窓の境目を 1 回挟んでも届く）。
                HttpResponseMessage limited = null;
                int sent = 0;
                string userName = "e2e_rt5691_" + Guid.NewGuid().ToString("N").Substring(0, 8);

                for (int i = 0; i < permits * 2 + 10 && limited == null; i++)
                {
                    HttpResponseMessage res = await AccountFlowTests.PostLoginAsync(client, userName, "wrong-password-569");
                    sent++;

                    if ((int)res.StatusCode == 429)
                    {
                        limited = res;
                    }
                    else
                    {
                        res.Dispose();
                    }
                }

                r.Verify("429 が返る", limited != null, "429",
                    (limited == null) ? sent + " 回送っても 429 にならなかった" : "429");

                Assert.NotNull(limited);

                using (limited)
                {
                    r.Observe("429 までに要した回数", sent.ToString(),
                        "**上限は " + permits + " 回**（窓の境目を挟むと多くなり、同じ送信元の前の要求（種データの用意のサインインなど）と同じ窓なら少なくなる）");

                    IEnumerable<string> values = null;
                    string retryAfter = limited.Headers.TryGetValues("Retry-After", out values)
                        ? string.Join(", ", values) : null;

                    int seconds = 0;

                    r.Verify("Retry-After が付く（秒）",
                        int.TryParse(retryAfter ?? "", out seconds) && 0 < seconds && seconds <= window,
                        "1 〜 " + window + " 秒", retryAfter ?? "（無し）");
                }

                r.Step("(2) 断られている間も、サインインの画面を開く GET は通る");

                using (HttpResponseMessage get = await client.GetAsync("/Account/Login"))
                {
                    r.Verify("GET /Account/Login は 200", get.StatusCode == HttpStatusCode.OK,
                        "200", ((int)get.StatusCode).ToString());
                }

                r.Step("(3) 同じアクションに届く別のパス（既定のルートの `{id}`・大文字小文字の違い）への POST も、上限に掛かる");

                //  **完全一致だけで見ていたので、`/Account/Login/x` で上限を外せた**（#569 の別モデルのレビュー）。
                //    **断っても数える**ので、途中で窓が変わっても、上限まで送れば 429 になる。
                foreach (string variant in new[] { "/Account/Login/569", "/account/LOGIN" })
                {
                    int status = 0;

                    for (int i = 0; i < permits * 2 + 10 && status != 429; i++)
                    {
                        using (HttpResponseMessage res = await AccountFlowTests.PostLoginAsync(
                            client, userName, "wrong-password-569", null, variant))
                        {
                            status = (int)res.StatusCode;
                        }
                    }

                    r.Verify("POST " + variant + " も 429", status == 429, "429", status.ToString());
                }

                r.Note("**この上限は、送信元アドレスで数える**（口ごとのレート制限とは別のバケツ）。"
                    + "**リバース プロキシの後ろでは、見えるアドレスがプロキシのものになる**"
                    + "（`13_CONFIGURATION.md`）。");

                r.Done();
            }
        }

        /// <summary>この配備の設定値（環境変数が構成ファイルより強い）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="key">設定キー</param>
        /// <param name="fallback">読めなかったときの値</param>
        /// <returns>値</returns>
        private static int SettingOf(IdPClient client, string key, int fallback)
        {
            string value = Environment.GetEnvironmentVariable(key);

            if (string.IsNullOrEmpty(value))
            {
                value = client.Config.Get(key);
            }

            int parsed = 0;
            return int.TryParse(value ?? "", out parsed) ? parsed : fallback;
        }
    }
}
