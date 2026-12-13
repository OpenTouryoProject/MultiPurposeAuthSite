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

                    string firstLine = head.ToString().Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
                    string[] parts = firstLine.Split(' ');
                    string target = (parts.Length >= 2) ? parts[1] : "";
                    string path = target.Split('?')[0];

                    this._hits.Enqueue(path);

                    Tuple<string, string> content;
                    byte[] body;
                    string status;
                    string type;

                    if (this._contents.TryGetValue(path, out content))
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
                        + "\r\nConnection: close\r\n\r\n");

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
