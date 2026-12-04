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
//* クラス名        ：PageDiagnostics
//* クラス日本語名  ：ブラウザのテストが落ちたときの手掛かり（画面の出来事と状態）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/04  玄人 幸道         新規（#468）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using Microsoft.Playwright;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// **ブラウザのテストが落ちたときに、原因を絞るための手掛かりを控える**（#468）。
    /// </summary>
    /// <remarks>
    /// **まれにしか落ちないテストは、落ちた後に再現できない。** 落ちた時点で、次を残す。
    ///
    /// | | 控えるもの |
    /// |---|---|
    /// | 出来事（時刻つき） | トップレベルの移動、**フォームの送信（POST）の要求**、失敗した要求、コンソールのエラー・警告、ページの例外、テストが付けた印（「押した」など） |
    /// | 画面の状態（`DescribeAsync`） | URL、`document.readyState`、jQuery の有無、`#Email` の値、`#Password` が空でないか（**値は控えない**）、検証のエラーの文面 |
    ///
    /// - **合否には使わない。** 落ちたときに、報告書の「補足」に出すだけである（通ったときは出さない）
    /// - 要求の本文・Cookie・パスワードは控えない（報告書は CI の成果物に残る）
    /// </remarks>
    public sealed class PageDiagnostics
    {
        /// <summary>控える出来事の上限</summary>
        private const int MaxEvents = 60;

        /// <summary>URL を控える長さの上限</summary>
        private const int MaxUrl = 160;

        /// <summary>出来事</summary>
        private readonly List<string> _events = new List<string>();

        /// <summary>控え始めた時刻</summary>
        private readonly DateTime _start = DateTime.UtcNow;

        /// <summary>コンストラクタ（ページの出来事を控え始める）</summary>
        /// <param name="page">IPage</param>
        public PageDiagnostics(IPage page)
        {
            page.FrameNavigated += (sender, frame) =>
            {
                if (frame.ParentFrame == null) this.Add("移動: " + PageDiagnostics.Shorten(frame.Url));
            };

            page.Request += (sender, req) =>
            {
                if (req.Method == "POST" && req.IsNavigationRequest)
                {
                    this.Add("送信: POST " + PageDiagnostics.Shorten(req.Url));
                }
            };

            page.RequestFailed += (sender, req) =>
                this.Add("要求の失敗: " + req.Method + " " + PageDiagnostics.Shorten(req.Url) + "（" + req.Failure + "）");

            page.Console += (sender, msg) =>
            {
                if (msg.Type == "error" || msg.Type == "warning") this.Add("console." + msg.Type + ": " + msg.Text);
            };

            page.PageError += (sender, error) => this.Add("ページの例外: " + error);
        }

        /// <summary>テストの印を控える（「押した」など）</summary>
        /// <param name="what">何をしたか</param>
        public void Mark(string what)
        {
            this.Add("テスト: " + what);
        }

        /// <summary>控えた出来事を、報告書の補足に出す</summary>
        /// <param name="r">TestReport</param>
        /// <param name="page">IPage</param>
        /// <returns>Task</returns>
        public async Task NoteAsync(TestReport r, IPage page)
        {
            r.Note("手掛かり（#468）：画面の状態 = " + await PageDiagnostics.DescribeAsync(page));

            string[] events;
            lock (this._events) events = this._events.ToArray();

            foreach (string e in events)
            {
                r.Note("手掛かり（#468）：" + e);
            }
        }

        /// <summary>画面の状態を読む（読めなければ、その旨）</summary>
        /// <param name="page">IPage</param>
        /// <returns>画面の状態</returns>
        public static async Task<string> DescribeAsync(IPage page)
        {
            try
            {
                string state = await page.EvaluateAsync<string>(@"() => {
                    const email = document.querySelector('#Email');
                    const password = document.querySelector('#Password');
                    const errors = Array.from(document.querySelectorAll('.field-validation-error, .validation-summary-errors li, .text-danger'))
                        .map(x => x.textContent.trim()).filter(t => t).slice(0, 5);
                    return JSON.stringify({
                        readyState: document.readyState,
                        jQuery: typeof window.jQuery !== 'undefined',
                        email: email ? email.value : null,
                        passwordFilled: password ? password.value.length > 0 : null,
                        errors: errors
                    });
                }");

                return PageDiagnostics.Shorten(page.Url) + " " + state;
            }
            catch (PlaywrightException ex)
            {
                return PageDiagnostics.Shorten(page.Url) + "（読めない：" + ex.Message.Split('\n')[0] + "）";
            }
        }

        /// <summary>出来事を控える</summary>
        /// <param name="text">出来事</param>
        private void Add(string text)
        {
            lock (this._events)
            {
                if (this._events.Count < PageDiagnostics.MaxEvents)
                {
                    this._events.Add(string.Format("+{0:0.000} 秒 {1}", (DateTime.UtcNow - this._start).TotalSeconds, text));
                }
            }
        }

        /// <summary>長い URL を詰める</summary>
        /// <param name="url">URL</param>
        /// <returns>詰めた URL</returns>
        private static string Shorten(string url)
        {
            url = url ?? "";
            return url.Length <= PageDiagnostics.MaxUrl ? url : url.Substring(0, PageDiagnostics.MaxUrl) + "…";
        }
    }
}
