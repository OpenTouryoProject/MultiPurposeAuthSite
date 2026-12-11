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
//* クラス名        ：UnreadableInput
//* クラス日本語名  ：読めない入力を送り、落ちないこと・形が崩れないことを判定する（#488）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規（#488）
//*  2026/12/11  玄人 幸道         サーバの上限で断られる段階（jsonOnError=false）では、応答の前に接続を切られたことも「断られた」とした（通しの負荷でまれに落ちた。#527）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Net.Http;
using System.Threading.Tasks;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// 読めない入力（型の違う値・形の崩れた値・文字・長さ・数）を 1 つの口へ送り、
    /// **落ちないこと・形が崩れないこと**をまとめて判定する（#488。`ANALYSIS-IdP.testcase.md` 2.4 節）。
    /// </summary>
    /// <remarks>
    /// ＜判定＞（人の決め。#488）
    ///   - **500 にならない**
    ///   - **リダイレクトにならない**（JSON を返す口は、リダイレクトしない。
    ///     **net48 版は例外を「エラー画面への 302」にする**ので、状態コードの 5xx だけでは見つからない）
    ///   - 断るなら、**エラー応答の形**（JSON の `error`。または `WWW-Authenticate` ヘッダ）。
    ///     **形の細かい規則（`error` の値・文字）は `ResponseShape` が当てる**（`IdPClient.ToJsonResponseAsync`）
    ///   - **受けてよいか（断るべきを受ける）は見ない**（#469・#486・#487）
    ///
    /// ＜観測＞
    ///   サイトの操作ログのエラーの行（`[ERROR]`・`[FATAL]`）の増えを、**合否に入れずに**残す。
    ///   **既定の配置（`C:\root\files\resource\MultiPurposeAuthSite\Log`）のときだけ読む**。**ほかのテストと同時に走るので、増えはこのテストのものとは限らない。**
    ///
    /// **どれが崩れたかを、まとめて出す**（1 つ目で止めると、残りが分からない。`RT-331.9` と同じ）。
    /// </remarks>
    public sealed class UnreadableInput
    {
        /// <summary>サイトの操作ログの既定の置き場所</summary>
        private const string DefaultLogDirectory = @"C:\root\files\resource\MultiPurposeAuthSite\Log";

        /// <summary>報告</summary>
        private readonly TestReport _report;

        /// <summary>テスト対象</summary>
        private readonly TargetInfo _target;

        /// <summary>送った値と、状態コード</summary>
        private readonly List<string> _statuses = new List<string>();

        /// <summary>判定に外れたもの</summary>
        private readonly List<string> _broken = new List<string>();

        /// <summary>始める前の、ログの例外の行の数（読めなければ -1）</summary>
        private readonly int _exceptionsBefore;

        /// <summary>コンストラクタ</summary>
        /// <param name="report">TestReport</param>
        /// <param name="target">テスト対象</param>
        public UnreadableInput(TestReport report, TargetInfo target)
        {
            this._report = report;
            this._target = target;
            this._exceptionsBefore = UnreadableInput.CountLoggedExceptions(target);
        }

        /// <summary>
        /// 送って、判定する。
        /// </summary>
        /// <param name="label">送った値の名前（報告に出す。**値そのものは書かない**）</param>
        /// <param name="request">要求</param>
        /// <param name="jsonOnError">断るときに、エラー応答の形（JSON の `error` か `WWW-Authenticate`）を求めるか</param>
        /// <returns>応答（接続を切られたときは null）</returns>
        /// <remarks>
        /// **`jsonOnError=false`（MPAS に届く前にサーバが断る大きさの値。500 にならないことだけを見る）では、
        /// 応答を読む前に接続を切られたことも「断られた」とする**（#527）。
        /// Kestrel はヘッダの上限を超えると 431 を返して接続を閉じるので、**送り終える前に閉じられると、
        /// 送り手は応答を読めずに接続のリセットを受ける**（通しの負荷の下で、まれに起きた）。500 ではないので、判定の意図に合う。
        /// **ほかの段階では、これまでどおり例外にする**（MPAS まで届くはずの値で接続を切られるのは、異常である）。
        /// </remarks>
        public async Task<JsonResponse> SendAsync(string label, Task<HttpResponseMessage> request, bool jsonOnError = true)
        {
            HttpResponseMessage res;

            try
            {
                res = await request;
            }
            catch (HttpRequestException ex) when (!jsonOnError && UnreadableInput.IsConnectionCut(ex))
            {
                this._statuses.Add(label + "=接続を切られた（サーバが断った）");
                return null;
            }

            JsonResponse json = await IdPClient.ToJsonResponseAsync(res);

            this.Add(label, json, jsonOnError);
            return json;
        }

        /// <summary>送受信の途中で、接続を切られたか（#527）</summary>
        /// <param name="ex">例外</param>
        /// <returns>中の例外に、接続の読み書きの失敗（IOException・SocketException）が在れば true</returns>
        private static bool IsConnectionCut(Exception ex)
        {
            for (Exception e = ex.InnerException; e != null; e = e.InnerException)
            {
                if (e is IOException || e is SocketException)
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// 受けた応答を、判定に加える（`IdPClient` の口が JsonResponse を返すとき）。
        /// </summary>
        /// <param name="label">送った値の名前</param>
        /// <param name="res">応答</param>
        /// <param name="jsonOnError">断るときに、エラー応答の形を求めるか</param>
        public void Add(string label, JsonResponse res, bool jsonOnError = true)
        {
            int code = (int)res.StatusCode;
            this._statuses.Add(label + "=" + code);

            string why = UnreadableInput.Judge(res, code, jsonOnError);

            if (why != null)
            {
                this._broken.Add(label + "（" + why + "）");
            }
        }

        /// <summary>
        /// 画面を返す口（`/authorize`・`/end_session` など）へ送って、判定する。
        /// </summary>
        /// <param name="label">送った値の名前</param>
        /// <param name="request">要求</param>
        /// <returns>応答</returns>
        /// <remarks>
        /// **画面を返す口は、正当な断りでもリダイレクトする**（RP へのエラー・サインインの画面）。
        /// そのため、**例外のエラー画面（`/Error/Index`。Open棟梁 の `FxErrorScreenPath`）へのリダイレクト**だけを落とす。
        /// **正当な断りのエラー画面は、リダイレクトせずに直に返す**（`View("Error")`）。
        /// </remarks>
        public async Task<AuthZResponse> SendScreenAsync(string label, Task<HttpResponseMessage> request)
        {
            AuthZResponse res = await IdPClient.ToAuthZResponseAsync(await request);
            this.AddScreen(label, res);
            return res;
        }

        /// <summary>
        /// 画面を返す口の応答を、判定に加える。
        /// </summary>
        /// <param name="label">送った値の名前</param>
        /// <param name="res">応答</param>
        public void AddScreen(string label, AuthZResponse res)
        {
            int code = (int)res.StatusCode;
            bool toErrorScreen = !string.IsNullOrEmpty(res.Location)
                && res.Location.IndexOf("/Error/Index", StringComparison.OrdinalIgnoreCase) >= 0;

            this._statuses.Add(label + "=" + code + (toErrorScreen ? "（/Error/Index）" : ""));

            if (code >= 500)
            {
                this._broken.Add(label + "（" + code + "）");
            }
            else if (toErrorScreen)
            {
                this._broken.Add(label + "（" + code + "：例外のエラー画面へのリダイレクト）");
            }
        }

        /// <summary>
        /// 判定をまとめて報告する。
        /// </summary>
        /// <param name="what">何を確かめたか</param>
        public void Report(string what)
        {
            this._report.Observe("状態コード", string.Join(" / ", this._statuses));

            //  **観測は、検証より先に書く**（検証に外れると、そこで止まる）。
            int after = UnreadableInput.CountLoggedExceptions(this._target);

            this._report.Observe("サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え",
                (this._exceptionsBefore < 0 || after < 0)
                    ? "読めない（既定の配置でない）"
                    : (after - this._exceptionsBefore).ToString(),
                "合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない");

            this._report.Verify(what, this._broken.Count == 0,
                "500・リダイレクト・形の崩れた応答が無い",
                this._broken.Count == 0 ? "無い" : string.Join(" / ", this._broken));
        }

        /// <summary>
        /// 応答を判定する。
        /// </summary>
        /// <param name="res">応答</param>
        /// <param name="code">状態コード</param>
        /// <param name="jsonOnError">断るときに、エラー応答の形を求めるか</param>
        /// <returns>外れた理由（外れていなければ null）</returns>
        private static string Judge(JsonResponse res, int code, bool jsonOnError)
        {
            if (code >= 500)
            {
                return code.ToString();
            }

            if (code >= 300 && code < 400)
            {
                return code + "：リダイレクト（net48 版では、例外のエラー画面へのリダイレクト）";
            }

            if (code >= 400 && jsonOnError)
            {
                bool hasError = res.IsJson && !string.IsNullOrEmpty(res.String("error"));
                bool hasChallenge = !string.IsNullOrEmpty(res.Header("WWW-Authenticate"));

                if (!hasError && !hasChallenge)
                {
                    return code + "：エラー応答の形でない";
                }
            }

            return null;
        }

        /// <summary>
        /// サイトの操作ログの、今日のエラーの行（`[ERROR]`・`[FATAL]`）を数える。
        /// </summary>
        /// <param name="target">テスト対象</param>
        /// <returns>行の数（読めなければ -1）</returns>
        private static int CountLoggedExceptions(TargetInfo target)
        {
            string name = (target.Key == "core" ? "ACCESS_Core." : "ACCESS.")
                + DateTime.Now.ToString("yyyy-MM-dd") + ".log";
            string path = Path.Combine(UnreadableInput.DefaultLogDirectory, name);

            if (!File.Exists(path))
            {
                return -1;
            }

            try
            {
                //  **サイトが書いている最中のファイル**なので、共有で開く。
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (StreamReader reader = new StreamReader(fs))
                {
                    int count = 0;
                    string line;

                    while ((line = reader.ReadLine()) != null)
                    {
                        if (line.Contains("[ERROR]") || line.Contains("[FATAL]"))
                        {
                            count++;
                        }
                    }

                    return count;
                }
            }
            catch (IOException)
            {
                return -1;
            }
        }
    }
}
