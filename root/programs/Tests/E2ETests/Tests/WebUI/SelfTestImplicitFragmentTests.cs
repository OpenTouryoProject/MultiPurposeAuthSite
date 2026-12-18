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
//* クラス名        ：SelfTestImplicitFragmentTests
//* クラス日本語名  ：RT-558 自己テストの Implicit の画面は、URL のフラグメントを HTML として書かない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/14  玄人 幸道         新規（#558）
//*  2026/12/17  玄人 幸道         WaitForFunctionAsync をやめ、WebUi.WaitUntilAsync で待つ（CSP の script-src 'self' の画面で eval が断られる。#576）
//**********************************************************************************

using System;
using System.Threading.Tasks;

using Microsoft.Playwright;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.WebUI</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.WebUI
{
    /// <summary>
    /// RT-558 自己テストの Implicit の画面（`/Account/OAuth2ImplicitGrantClient`）は、URL のフラグメントを HTML として書かない。
    /// </summary>
    /// <remarks>
    /// **画面は、フラグメントを解いた値を `JSON.stringify` して `#debug` に書く。** `JSON.stringify` は `&lt;` を逃がさないので、
    /// **以前は `innerHTML` に書いており、フラグメントに入れたタグが要素になり、OP のオリジンでスクリプトが動いた**（#558）。
    /// **フラグメントは URL を作った者が決める値**で、サインインしていなくても開ける（`[AllowAnonymous]`）。
    ///
    /// **ブラウザで開いて測る**（HttpClient ではフラグメントは送られず、スクリプトも動かない）。
    /// **直す前は、`onerror` のハンドラが動き、`#debug` に `img` の要素ができる。**
    /// 自己テストの口を閉じた構成（`IsLockedDownTestEndpoints=true`）では画面が出ない。**その構成は `-LockedDown -Filter "FullyQualifiedName~LockedDownTests"` だけで回す**ので、
    /// このクラスは走らない（閉じた構成を見て Skip する処理は持たない。閉じることは `RT-431.*` が測る）。
    /// </remarks>
    public class SelfTestImplicitFragmentTests : TargetTestBase
    {
        /// <summary>ハンドラが動くかを待つ長さ（ミリ秒）。画像の読み込みの失敗は、すぐには起きないことがある</summary>
        private const int WaitMilliseconds = 3000;

        /// <summary>
        /// フラグメントに入れるタグ。**動けば `window.__rt558` を立てる**（ほかの副作用は無い）。
        /// 存在しない画像（`src=q`）の読み込みに失敗すると `onerror` が動く。
        /// </summary>
        private const string Injected = "<img src=q onerror=window.__rt558=1>";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SelfTestImplicitFragmentTests(ITestOutputHelper output) : base(output) { }

        #region RT-558.1

        /// <summary>RT-558.1 フラグメントのタグは要素にならず、文字のまま出る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT558_1_フラグメントのタグは要素にならず文字のまま出る(string targetKey)
        {
            // **対象が起動していなければ Skip する**（Client が確かめ、種データも作らせる）。
            using (IdPClient probe = this.Client(targetKey)) { }

            TargetInfo target = TestEnv.Target(targetKey);

            TestReport r = this.Report("RT-558.1",
                "自己テストの Implicit の画面は、URL のフラグメントに入れたタグを、要素にせず文字のまま出す",
                "**フラグメントは URL を作った者が決める値**である。**HTML として書くと、OP のオリジンでスクリプトが動く**"
                + "（サインイン・同意・管理の画面と同じオリジン）。**文字として書けば、タグは要素にならない。**",
                "#558");

            using (WebUi.Session session = await WebUi.OpenAsync())
            await using (IBrowserContext context = await session.NewContextAsync(target))
            {
                IPage page = await context.NewPageAsync();

                r.Observe("使っているブラウザ", session.Channel);

                string url = target.Url("/Account/OAuth2ImplicitGrantClient")
                    + "#state=rt558&x=" + Uri.EscapeDataString(Injected);

                r.Target("GET /Account/OAuth2ImplicitGrantClient#state=rt558&x=" + Injected + "（" + target.BaseUrl + "）");

                r.Step("(1) タグを入れたフラグメントで、自己テストの Implicit の画面を開く");

                await WebUi.GotoAsync(page, url);

                //  **画面のスクリプトが #debug に書くのを待つ**（jQuery の ready の中で書く）。
                //    **`WaitForFunctionAsync` は CSP の下で断られる**ので、`WebUi.WaitUntilAsync` で待つ（#576）。
                bool written = await WebUi.WaitUntilAsync(page,
                    "() => (document.getElementById('debug') || {}).textContent.indexOf('Objected fragment') >= 0", 30000);

                Assert.True(written, "前提: 画面のスクリプトが #debug に書くこと");

                //  **ハンドラが動く余地を残してから見る**（直す前は、画像の読み込みの失敗の後に動く）。
                await Task.Delay(WaitMilliseconds);

                bool ran = await page.EvaluateAsync<bool>("() => window.__rt558 === 1");
                int elements = await page.EvaluateAsync<int>(
                    "() => document.querySelectorAll('#debug *').length");
                string text = await page.EvaluateAsync<string>(
                    "() => document.getElementById('debug').textContent");

                r.Verify("フラグメントのタグのハンドラが動かない", !ran,
                    "動かない", ran ? "**動いた（OP のオリジンでスクリプトが動く）**" : "動かない");

                r.Verify("#debug に要素ができない", elements == 0,
                    "0", elements.ToString());

                bool literal = text.Contains(Injected);

                r.Verify("タグは文字のまま出る", literal,
                    "「" + Injected + "」を含む", literal ? "含む" : "**含まない**");

                r.Done();
            }
        }

        #endregion
    }
}
