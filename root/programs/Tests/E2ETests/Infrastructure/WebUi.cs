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
//* クラス名        ：WebUi
//* クラス日本語名  ：ブラウザでしか測れないものを測るための土台
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/10  玄人 幸道         新規（#277 の段階 7）
//*  2026/11/01  玄人 幸道         サインイン後の遷移で load を待たない（#325）
//*  2026/11/27  玄人 幸道         ブラウザの言語を日本語にする（Locale = ja-JP。英語の OS の GitHub Actions のランナーでも同じ画面になるように。#348）
//*  2026/12/10  玄人 幸道         リダイレクトで移った画面のボタンを、スクリプトが動いてから押し、送信が出なければ押し直す ClickToSendAsync を足した（#509）
//*  2026/12/17  玄人 幸道         WaitForFunctionAsync をやめ、EvaluateAsync で待つ WaitUntilAsync を足した（CSP の script-src 'self' の画面で eval が断られる。#576）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;

using Microsoft.Playwright;

using Xunit;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Infrastructure</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// ブラウザ（Chromium）でサイトを触るための土台（#277 の段階 7）。
    /// </summary>
    /// <remarks>
    /// **ここに置くのは、ブラウザでしか測れないものだけ**である。
    ///
    /// | | |
    /// |---|---|
    /// | ここで測る | **描画**（見て分かるか）、**JavaScript が要る画面**、**ブラウザ側の Cookie の扱い** |
    /// | ここで測らない | **HttpClient で測れるもの**。分野別のフォルダ（`Tests/Basic` など）に置く |
    ///
    /// **なぜ要るか。** **#277 の段階 6 の不具合**
    /// （Bootstrap 5 の `.form-control` が `appearance: none` を付け、
    /// **チェックの印が描かれなかった**）は、**HttpClient では原理的に見えない。**
    /// **値は正しく往復していた**ので、**画面を見るまで原因が分からなかった。**
    ///
    /// **ブラウザが無ければ Skip する**（netfx 版やコンテナと同じ流儀）。
    /// **入れ方** :
    ///
    /// ```
    /// pwsh programs\Tests\E2ETests\bin\Debug\net10.0\playwright.ps1 install chromium
    /// ```
    /// </remarks>
    public static class WebUi
    {
        #region ブラウザ

        /// <summary>ブラウザを開く（入っていなければ Skip する）</summary>
        /// <returns>IPlaywright と IBrowser</returns>
        /// <remarks>
        /// **呼ぶ側が using で閉じること**（`Browser` を Dispose すると Playwright も止まる）。
        /// **証明書は自己署名**なので、エラーを無視して開く。
        /// </remarks>
        public static async Task<Session> OpenAsync()
        {
            IPlaywright playwright;

            try
            {
                playwright = await Playwright.CreateAsync();
            }
            catch (Exception e)
            {
                Skip.If(true, "Playwright の driver を起動できません（" + e.GetType().Name + "）。");

                throw;
            }

            //  **3 通りを順に試す。**
            //    1. Playwright が持ってくる Chromium（`playwright.ps1 install chromium`）
            //    2. 入っている Google Chrome
            //    3. 入っている Microsoft Edge
            //
            //    **1 だけにしない。** **その場でダウンロードが要る**ので、
            //    **回線が通らない環境では、そのためだけに測れなくなる**（実測で踏んだ）。
            //    **2 / 3 は、開発機にはたいてい在る。**
            string reason = "";

            foreach (string channel in new string[] { null, "chrome", "msedge" })
            {
                try
                {
                    IBrowser browser = await playwright.Chromium.LaunchAsync(
                        new BrowserTypeLaunchOptions()
                        {
                            Headless = true,
                            Channel = channel
                        });

                    return new Session(playwright, browser, channel ?? "chromium");
                }
                catch (PlaywrightException e)
                {
                    reason += (channel ?? "chromium") + " : "
                        + e.Message.Split('\n')[0].Trim() + " / ";
                }
            }

            playwright.Dispose();

            //  **どれも開けない。**
            //    **netfx 版やコンテナと同じ扱い**（建っていなければ Skip）。
            Skip.If(true,
                "ブラウザを開けません。bin\\Debug\\net10.0\\playwright.ps1 install chromium "
                + "で入れるか、Chrome / Edge を入れてください（"
                + reason.TrimEnd(' ', '/') + "）。");

            throw new InvalidOperationException(reason);
        }

        /// <summary>開いたブラウザ（使い終わったら閉じる）</summary>
        public sealed class Session : IDisposable
        {
            /// <summary>コンストラクタ</summary>
            /// <param name="playwright">IPlaywright</param>
            /// <param name="browser">IBrowser</param>
            public Session(IPlaywright playwright, IBrowser browser, string channel)
            {
                this.Playwright = playwright;
                this.Browser = browser;
                this.Channel = channel;
            }

            /// <summary>使っているブラウザ（chromium / chrome / msedge）</summary>
            public string Channel { get; private set; }

            /// <summary>IPlaywright</summary>
            public IPlaywright Playwright { get; private set; }

            /// <summary>IBrowser</summary>
            public IBrowser Browser { get; private set; }

            /// <summary>自己署名の証明書を受け入れる文脈を作る</summary>
            /// <param name="target">対象（クライアント証明書を渡す先。省略可）</param>
            /// <returns>IBrowserContext</returns>
            /// <remarks>
            /// **クライアント証明書を渡す**（#277 の段階 7）。
            ///
            /// **E2E の net10.0 版は、mTLS を測るために
            /// `ClientCertificateMode.AllowCertificate` で起動している**
            /// （`test.ps1 -Launch` が `Tests/MtlsTestHook` を読ませる。#226）。
            /// **「無くても通す」設定だが、TLS では、サーバが証明書を要求する。**
            ///
            /// **HttpClient は、持っていなければ空で答えて先に進む。**
            /// **ブラウザは、どれを出すかを人に選ばせる**ので、
            /// **画面の無い Chromium では、そこで止まる**（**実測** : `goto` が 30 秒で時間切れ。
            /// **失敗した要求は 0 件**で、**同じサイトに HttpClient では届いていた**）。
            ///
            /// **原因はこれだけである**（**実測** : フックを読ませずに起動すると、
            /// **同じ通しの中で 10 秒で通った**）。
            ///
            /// **そこで、その場で作った自己署名のクライアント証明書を渡す。**
            /// **サーバは発行元を問わずに受け付ける**（`AllowAnyClientCertificate`）ので、
            /// **これで選択が要らなくなる。** **測っている内容は変わらない**
            /// （**この証明書で何かを認証しているわけではない**）。
            /// </remarks>
            public Task<IBrowserContext> NewContextAsync(TargetInfo target = null)
            {
                //  **言語は日本語にする**（Accept-Language と navigator.language。#348）。
                //    **net48 版は要求の言語に従う**ので、英語の OS（GitHub Actions のランナー）でも日本語の画面にそろえる（IdPClient.UseJapanese と同じ）。
                BrowserNewContextOptions options =
                    new BrowserNewContextOptions() { IgnoreHTTPSErrors = true, Locale = "ja-JP" };

                if (target != null)
                {
                    string keyPem;
                    string certPem =
                        TestCertificate.CreateClientCertificatePem("CN=e2e-webui", out keyPem);

                    options.ClientCertificates = new List<ClientCertificate>()
                    {
                        new ClientCertificate()
                        {
                            //  **Origin は scheme://host:port まで**（パスは付けない）。
                            Origin = new Uri(target.BaseUrl)
                                .GetLeftPart(UriPartial.Authority),
                            Cert = Encoding.UTF8.GetBytes(certPem),
                            Key = Encoding.UTF8.GetBytes(keyPem)
                        }
                    };
                }

                return this.Browser.NewContextAsync(options);
            }

            /// <summary>閉じる</summary>
            public void Dispose()
            {
                try
                {
                    this.Browser.CloseAsync().GetAwaiter().GetResult();
                }
                catch (Exception)
                {
                    // 閉じられなくても、測定の結果は変わらない。
                }

                this.Playwright.Dispose();
            }
        }

        /// <summary>画面を開く</summary>
        /// <param name="page">IPage</param>
        /// <param name="url">URL</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **`load` ではなく `DOMContentLoaded` で進める。**
        /// **`load` は、絵や外部の資源まで待つ**ので、測りたいこと（描画）には要らない。
        /// </remarks>
        public static Task GotoAsync(IPage page, string url)
        {
            return page.GotoAsync(url,
                new PageGotoOptions() { WaitUntil = WaitUntilState.DOMContentLoaded });
        }

        /// <summary>
        /// 画面の中の条件（関数の文字列）が true になるまで待つ（#576）。
        /// </summary>
        /// <param name="page">IPage</param>
        /// <param name="predicate">条件（`() => …` の形の関数の文字列）</param>
        /// <param name="timeoutMilliseconds">待つ上限（ミリ秒）</param>
        /// <returns>上限までに true になれば true</returns>
        /// <remarks>
        /// **`WaitForFunctionAsync` を使わない。** 待つ間の判定を、画面の中で文字列から関数を作って（`eval`）動かすので、
        /// **CSP の `script-src 'self'` を付けた画面では断られ、例外になる**（#576 の後の通しで、ID 連携の上流の画面で落ちた）。
        /// **`EvaluateAsync` は画面の CSP を受けない**ので、それで繰り返し確かめる。画面の移動の最中の例外は、読み直す。
        /// </remarks>
        public static async Task<bool> WaitUntilAsync(IPage page, string predicate, int timeoutMilliseconds)
        {
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMilliseconds);

            while (true)
            {
                try
                {
                    if (await page.EvaluateAsync<bool>(predicate))
                    {
                        return true;
                    }
                }
                catch (PlaywrightException)
                {
                    //  画面の移動の最中（読み直す）。
                }

                if (deadline < DateTime.UtcNow)
                {
                    return false;
                }

                await Task.Delay(100);
            }
        }

        /// <summary>
        /// リダイレクトで移った画面のボタンを、画面のスクリプトが動いてから押し、送信が出なければ 1 回だけ押し直す（#509）。
        /// </summary>
        /// <param name="page">IPage</param>
        /// <param name="selector">押すボタン</param>
        /// <param name="diag">手掛かり（#468。null なら控えない）</param>
        /// <param name="label">手掛かりに出す名前</param>
        /// <returns>押し直したら true</returns>
        /// <remarks>
        /// **サインインの画面のボタンは `type="button"` で、送信するのは、ページの末尾のスクリプトが付けるハンドラだけ**である（#440）。
        /// **`GotoAsync` で開いた画面は `DOMContentLoaded`（末尾のスクリプトが動いた後）まで待つが、
        /// リダイレクトで移った画面は、URL が変わった時点で次へ進む**ので、要素が現れてもハンドラがまだ無いことがある。
        /// **そのときに押すと、何も起きない**（通しの負荷で、上流のサインインの画面に移って 0.6 秒で押し、送信が出なかった。#509）。
        ///
        /// - **押す前に、`document.readyState` が `loading` でなくなるのを待つ**（末尾のスクリプトまで動いた）
        /// - **それでも数秒、要求が出なければ、1 回だけ押し直し、手掛かりに残す**（押し直しても出なければ、呼び出し元の確かめで落ちる。製品の不具合を隠さない）
        /// </remarks>
        public static async Task<bool> ClickToSendAsync(IPage page, string selector, PageDiagnostics diag, string label)
        {
            if (!await WebUi.WaitUntilAsync(page, "() => document.readyState !== 'loading'", WebUi.ScriptReadySeconds * 1000))
            {
                throw new TimeoutException("画面のスクリプトが動き終わらなかった : " + page.Url);
            }

            bool sent = false;
            EventHandler<IRequest> onRequest = (sender, req) => { sent = true; };
            page.Request += onRequest;

            try
            {
                diag?.Mark(label + " を押す");
                await page.ClickAsync(selector);
                diag?.Mark(label + " を押した");

                DateTime deadline = DateTime.UtcNow.AddSeconds(WebUi.ResendSeconds);

                while (!sent && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(100);
                }

                if (sent)
                {
                    return false;
                }

                diag?.Mark(label + " を押しても " + WebUi.ResendSeconds + " 秒、要求が出ないので、押し直す");

                try
                {
                    await page.ClickAsync(selector, new PageClickOptions() { Timeout = WebUi.ResendSeconds * 1000 });
                }
                catch (PlaywrightException)
                {
                    //  押し直す前に画面が移った（遅れて送信された）。
                }

                return true;
            }
            finally
            {
                page.Request -= onRequest;
            }
        }

        /// <summary>画面のスクリプトが動くのを待つ上限（秒。#509）</summary>
        private const int ScriptReadySeconds = 30;

        /// <summary>押してから要求が出るのを待つ秒数。過ぎたら押し直す（#509）</summary>
        private const int ResendSeconds = 5;

        #endregion

        #region サインイン

        /// <summary>画面からサインインする</summary>
        /// <param name="page">IPage</param>
        /// <param name="target">対象</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **サインイン画面のボタンは、JavaScript で隠しフィールドを埋めてから submit する**
        /// （`submitButtonName`）。**ブラウザなので、そのまま押せばよい。**
        /// </remarks>
        public static async Task SignInAsync(
            IPage page, TargetInfo target, string userName, string password)
        {
            await WebUi.GotoAsync(page, target.Url("/Account/Login"));

            await page.FillAsync("#Email", userName);
            await page.FillAsync("#Password", password);
            await page.ClickAsync("#normal_signin");

            //  **`WaitForURLAsync` を使わず、`page.Url` を見る**（#325）。
            //    `load` も `NetworkIdle` も発火して `/` に移った後で、`WaitForURLAsync` がタイムアウトしたことがある。
            DateTime deadline = DateTime.UtcNow.AddSeconds(30);

            while (page.Url.Contains("/Account/Login"))
            {
                if (deadline < DateTime.UtcNow)
                {
                    throw new TimeoutException("サインインの画面から移らなかった : " + page.Url);
                }

                await Task.Delay(100);
            }

            //  **`WaitForLoadStateAsync` も使わない**（#325）。
            //    `load` と `NetworkIdle` は記録されたのに `DOMContentLoaded` が記録されず、30 秒待って落ちた。
            //    **読み込みの状態の通知を待たず、文書そのものを見る。**
            await page.Locator("body").WaitForAsync(
                new LocatorWaitForOptions { State = WaitForSelectorState.Attached });
        }

        #endregion
    }
}
