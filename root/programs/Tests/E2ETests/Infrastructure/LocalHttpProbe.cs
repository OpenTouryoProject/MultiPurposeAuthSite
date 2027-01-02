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
//* クラス名        ：LocalHttpProbe
//* クラス日本語名  ：テスト自身が HTTP を受けて、中身を配り、取りに来た数を数える
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/13  玄人 幸道         新規（#484。XXE で外へ取りに行かないこと・差し替えたメタデータを読ませることを測る）
//*  2027/01/02  玄人 幸道         パスに、リダイレクトを返す口（Redirect）を足し、要求の本文を読み切ってから返すようにした（#658。上流の口がリダイレクトしたときを測る）
//**********************************************************************************

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// **テスト自身が `http://127.0.0.1:<空いたポート>/` で HTTP を受け**、登録した中身を配り、**来た要求のパスを数える**（#484）。
    /// </summary>
    /// <remarks>
    /// - **XXE で、受けた側が外へ取りに行かないこと**を測る（来なければ 0）。**テスト対象のサイトは同じ機械で動く**ので、`127.0.0.1` に届く
    ///   （Linux の CI も、サイトはランナーの上で動く。コンテナの中の上流には届かない）
    /// - **差し替えたメタデータを、テスト対象に読ませる**（ID 連携の上流のメタデータの URL にする）
    /// - **`HttpListener` は使わない**（Windows では URL の予約（管理者の権限）が要ることがある）。`TcpListener` で 1 要求ずつ受け、`Connection: close` で返す
    /// - 登録の無いパスには 404 を返す（来たことは数える）
    /// </remarks>
    public sealed class LocalHttpProbe : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();
        private readonly ConcurrentDictionary<string, Tuple<string, string>> _contents = new ConcurrentDictionary<string, Tuple<string, string>>();
        private readonly ConcurrentQueue<string> _hits = new ConcurrentQueue<string>();
        private readonly ConcurrentDictionary<string, Tuple<int, string>> _redirects = new ConcurrentDictionary<string, Tuple<int, string>>();

        /// <summary>受ける URL の先頭（`http://127.0.0.1:<ポート>`。末尾の / は無い）</summary>
        public string BaseUrl { get; }

        /// <summary>空いたポートで受け始める</summary>
        public LocalHttpProbe()
        {
            this._listener = new TcpListener(IPAddress.Loopback, 0);
            this._listener.Start();
            this.BaseUrl = "http://127.0.0.1:" + ((IPEndPoint)this._listener.LocalEndpoint).Port;
            Task.Run(() => this.AcceptLoopAsync());
        }

        /// <summary>パスに中身を登録する</summary>
        /// <param name="path">パス（/ 始まり。クエリは含めない）</param>
        /// <param name="contentType">Content-Type</param>
        /// <param name="body">本文</param>
        /// <returns>そのパスの URL</returns>
        public string Serve(string path, string contentType, string body)
        {
            this._contents[path] = Tuple.Create(contentType, body);
            return this.BaseUrl + path;
        }

        /// <summary>パスに、リダイレクトの応答を登録する（#658）</summary>
        /// <param name="path">パス（/ 始まり。クエリは含めない）</param>
        /// <param name="statusCode">状態コード（307 など）</param>
        /// <param name="location">Location の URL</param>
        /// <returns>そのパスの URL</returns>
        public string Redirect(string path, int statusCode, string location)
        {
            this._redirects[path] = Tuple.Create(statusCode, location);
            return this.BaseUrl + path;
        }

        /// <summary>パスの URL（中身は登録しない。来たかを数えるだけ）</summary>
        /// <param name="path">パス（/ 始まり）</param>
        /// <returns>URL</returns>
        public string Url(string path)
        {
            return this.BaseUrl + path;
        }

        /// <summary>その接頭辞で始まるパスに来た数</summary>
        /// <param name="prefix">パスの接頭辞（/ 始まり）</param>
        /// <returns>数</returns>
        public int HitsUnder(string prefix)
        {
            int n = 0;

            foreach (string path in this._hits)
            {
                if (path.StartsWith(prefix, StringComparison.Ordinal))
                {
                    n++;
                }
            }

            return n;
        }

        /// <summary>止める</summary>
        public void Dispose()
        {
            this._cts.Cancel();
            this._listener.Stop();
            this._cts.Dispose();
        }

        /// <summary>受け続ける</summary>
        /// <returns>Task</returns>
        private async Task AcceptLoopAsync()
        {
            while (!this._cts.IsCancellationRequested)
            {
                TcpClient tcp;

                try
                {
                    tcp = await this._listener.AcceptTcpClientAsync();
                }
                catch (Exception e) when (e is ObjectDisposedException || e is SocketException || e is InvalidOperationException)
                {
                    return;
                }

                _ = Task.Run(() => this.HandleAsync(tcp));
            }
        }

        /// <summary>要求の本文（`Content-Length` の分）を読み切る。`Expect: 100-continue` なら先に `100 Continue` を返す（#658）</summary>
        /// <param name="stream">NetworkStream</param>
        /// <param name="buffer">読み込みの領域</param>
        /// <param name="head">ここまでに読んだもの（頭と、続けて届いた本文の一部）</param>
        /// <returns>Task</returns>
        private static async Task DrainBodyAsync(NetworkStream stream, byte[] buffer, StringBuilder head)
        {
            string text = head.ToString();
            int end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);

            if (end < 0)
            {
                return;
            }

            int length = 0;
            bool expectContinue = false;

            foreach (string line in text.Substring(0, end).Split(new[] { "\r\n" }, StringSplitOptions.None))
            {
                int colon = line.IndexOf(':');

                if (colon <= 0)
                {
                    continue;
                }

                string name = line.Substring(0, colon).Trim();
                string value = line.Substring(colon + 1).Trim();

                if (string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    int.TryParse(value, out length);
                }
                else if (string.Equals(name, "Expect", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(value, "100-continue", StringComparison.OrdinalIgnoreCase))
                {
                    expectContinue = true;
                }
            }

            //  頭は ASCII で読んでいるので、本文の既に届いた分も 1 文字 1 バイトで数えられる。
            int received = text.Length - (end + 4);

            if (received >= length)
            {
                return;
            }

            if (expectContinue)
            {
                byte[] proceed = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");
                await stream.WriteAsync(proceed, 0, proceed.Length);
                await stream.FlushAsync();
            }

            while (received < length)
            {
                int read = await stream.ReadAsync(buffer, 0, Math.Min(buffer.Length, length - received));

                if (read <= 0)
                {
                    return;
                }

                received += read;
            }
        }

        /// <summary>1 つの接続で 1 要求を受けて返す</summary>
        /// <param name="tcp">TcpClient</param>
        /// <returns>Task</returns>
        private async Task HandleAsync(TcpClient tcp)
        {
            using (tcp)
            {
                try
                {
                    tcp.ReceiveTimeout = 10000;
                    NetworkStream stream = tcp.GetStream();
                    byte[] buffer = new byte[8192];
                    StringBuilder head = new StringBuilder();

                    while (head.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal) < 0 && head.Length < 65536)
                    {
                        int read = await stream.ReadAsync(buffer, 0, buffer.Length);

                        if (read <= 0)
                        {
                            break;
                        }

                        head.Append(Encoding.ASCII.GetString(buffer, 0, read));
                    }

                    //  **本文（POST）を読み切ってから返す**（#658）。読まずに返して閉じると、本文を送っている最中の相手は、接続を切られたと見る。
                    //    **.NET Framework の HttpClient は POST に `Expect: 100-continue` を付け、`100 Continue` を待ってから本文を送る**ので、先に返す。
                    await LocalHttpProbe.DrainBodyAsync(stream, buffer, head);

                    string firstLine = head.ToString().Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
                    string[] parts = firstLine.Split(' ');
                    string target = (parts.Length >= 2) ? parts[1] : "";
                    string path = target.Split('?')[0];

                    this._hits.Enqueue(path);

                    Tuple<string, string> content;
                    Tuple<int, string> redirect;
                    byte[] body;
                    string status;
                    string type;
                    string location = "";

                    if (this._redirects.TryGetValue(path, out redirect))
                    {
                        status = redirect.Item1 + " Redirect";
                        type = "text/plain";
                        body = Encoding.UTF8.GetBytes("redirect");
                        location = "Location: " + redirect.Item2 + "\r\n";
                    }
                    else if (this._contents.TryGetValue(path, out content))
                    {
                        status = "200 OK";
                        type = content.Item1;
                        body = Encoding.UTF8.GetBytes(content.Item2);
                    }
                    else
                    {
                        status = "404 Not Found";
                        type = "text/plain";
                        body = Encoding.UTF8.GetBytes("not found");
                    }

                    byte[] header = Encoding.ASCII.GetBytes(
                        "HTTP/1.1 " + status + "\r\nContent-Type: " + type + "; charset=utf-8\r\nContent-Length: " + body.Length
                        + "\r\n" + location + "Connection: close\r\n\r\n");

                    await stream.WriteAsync(header, 0, header.Length);
                    await stream.WriteAsync(body, 0, body.Length);
                    await stream.FlushAsync();
                }
                catch (Exception e) when (e is System.IO.IOException || e is SocketException || e is ObjectDisposedException)
                {
                    // 相手が切った。数えるのは要求の行を読めたものだけ。
                }
            }
        }
    }
}
