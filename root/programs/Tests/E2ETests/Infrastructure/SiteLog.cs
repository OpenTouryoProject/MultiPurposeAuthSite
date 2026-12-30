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
//* クラス名        ：SiteLog
//* クラス日本語名  ：テスト対象のサイトの操作ログを読む
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/30  玄人 幸道         新規（サイトが断った理由を、操作ログから読む。#631）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml.Linq;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// **テスト対象のサイトの操作ログ（log4net の `OPERATION`）から、サイトが断った理由を読む**（#631）。
    /// </summary>
    /// <remarks>
    /// **画面（利用者に見せる共通のエラー画面）には、理由が出ない。** 断ったことは「サインインしない」で測れるが、
    /// **測りたい理由より先に、別の理由で断られて「通って」いないか**（QUALITY.md 4 節）は、理由を読まないと分からない。
    ///
    /// - ログの場所は、**サイトの構成ファイルの `FxLog4NetConfFile` が指す log4net の構成**の、
    ///   appender `OPERATION` の `File` と `DatePattern` から作る（テストの側に場所を持たない）
    /// - 行は、**サイトが作った要求の ID で引く**（同時に走るほかのテストの行と見分けるため）。
    ///   書式は `CmnSaml2Response.IdFederationNotAcceptedTrace`（変えるなら、両方を直す）
    /// - **ログを読めない配備**（構成・ファイルが無い、別の機械のサイト）**では、`Readable` が false になる。**
    ///   呼ぶ側は、理由の確かめだけを観測に落とす（断ったことの検証は残す）
    ///
    /// ※ 読んだ行をそのままコンソール・報告に出さない（利用者の値を含みうる）。返すのは理由の名前だけ。
    /// </remarks>
    public static class SiteLog
    {
        /// <summary>ID 連携の ACS が断ったときの行の先頭（`CmnSaml2Response.IdFederationNotAcceptedTrace`）</summary>
        public const string IdFederationNotAccepted = "The SAML2 ID federation was not accepted.";

        /// <summary>行が書かれるのを待つ長さ（ACS の応答の前に書くので、ふつうは待たない）</summary>
        private static readonly TimeSpan WaitForLine = TimeSpan.FromSeconds(3);

        /// <summary>読んだ結果</summary>
        public sealed class Refusal
        {
            /// <summary>操作ログを読めたか（false なら、理由の確かめを観測に落とす）</summary>
            public bool Readable { get; set; }

            /// <summary>読めなかったわけ（報告に出す。配備ごとの値を含めない）</summary>
            public string WhyUnreadable { get; set; }

            /// <summary>理由の名前（`SAML2VerifyResult.Reasons` の名前か `AlreadyUsed`。行が無ければ null）</summary>
            public string Code { get; set; }

            /// <summary>報告に出す形（理由の名前か、行が無いこと）</summary>
            /// <returns>文字列</returns>
            public string Shown
            {
                get { return this.Code ?? "（要求の ID の行が無い）"; }
            }
        }

        /// <summary>
        /// ID 連携の ACS が、その要求（AuthnRequest の ID）の応答を断った理由を、操作ログから読む。
        /// </summary>
        /// <param name="config">テスト対象のサイトの構成ファイル</param>
        /// <param name="requestId">下流が送った AuthnRequest の ID（上流の応答の `InResponseTo`）</param>
        /// <returns>読んだ結果</returns>
        public static async Task<Refusal> IdFederationRefusalAsync(AppConfig config, string requestId)
        {
            string why;
            List<string> files = SiteLog.OperationLogFiles(config, out why);

            if (files == null)
            {
                return new Refusal() { Readable = false, WhyUnreadable = why };
            }

            //  **`request: <ID>]` で閉じて探す**（ID の前方一致で、ほかの要求の行を拾わない）。
            string key = "request: " + requestId + "]";
            Regex code = new Regex(@"\[code: ([A-Za-z]+),");
            DateTime until = DateTime.UtcNow + SiteLog.WaitForLine;

            while (true)
            {
                bool anyRead = false;

                foreach (string file in files)
                {
                    string text = SiteLog.ReadShared(file);

                    if (text == null)
                    {
                        continue;
                    }

                    anyRead = true;

                    string line = text.Split('\n')
                        .LastOrDefault(l => l.Contains(SiteLog.IdFederationNotAccepted) && l.Contains(key));

                    if (line != null)
                    {
                        Match m = code.Match(line);
                        return new Refusal() { Readable = true, Code = m.Success ? m.Groups[1].Value : "（理由の名前が読めない行）" };
                    }
                }

                if (!anyRead)
                {
                    return new Refusal() { Readable = false, WhyUnreadable = "操作ログのファイルが無いか、開けない" };
                }

                if (until <= DateTime.UtcNow)
                {
                    return new Refusal() { Readable = true, Code = null };
                }

                await Task.Delay(200);
            }
        }

        /// <summary>今日と昨日（日付の変わり目）の操作ログのファイルと、日付の付かないファイルのパスを返す（読めない構成なら null）</summary>
        /// <param name="config">構成ファイル</param>
        /// <param name="why">null を返すときのわけ</param>
        /// <returns>パス</returns>
        private static List<string> OperationLogFiles(AppConfig config, out string why)
        {
            why = null;

            string confPath = config.Get("FxLog4NetConfFile");

            if (string.IsNullOrEmpty(confPath) || !File.Exists(confPath))
            {
                why = "構成の FxLog4NetConfFile が無いか、その log4net の構成が無い";
                return null;
            }

            string baseName;
            string datePattern;

            try
            {
                XElement appender = XDocument.Load(confPath).Descendants("appender")
                    .FirstOrDefault(a => (string)a.Attribute("name") == "OPERATION");

                baseName = SiteLog.ParamOf(appender, "File");
                datePattern = SiteLog.ParamOf(appender, "DatePattern");
            }
            catch (Exception e)
            {
                why = "log4net の構成を読めない（" + e.GetType().Name + "）";
                return null;
            }

            if (string.IsNullOrEmpty(baseName) || string.IsNullOrEmpty(datePattern))
            {
                why = "log4net の構成に、OPERATION の File・DatePattern が無い";
                return null;
            }

            //  **log4net の DatePattern は、.NET の書式（`"."yyyy-MM-dd".log"`。引用符の中は文字のまま）**で、
            //  **日付はサイトの機械の地方時**（E2E と同じ機械で動く前提）。
            //  **`StaticLogFileName` が true の構成では、今日の分は `File` の名前のまま書く**ので、その名前も読む
            //  （雛形は false。読まないと、読めるのに行が無いとして落ちる。#631 の別モデルのレビュー）。
            DateTime now = DateTime.Now;

            return new List<string>()
            {
                baseName + now.ToString(datePattern, CultureInfo.InvariantCulture),
                baseName + now.AddDays(-1).ToString(datePattern, CultureInfo.InvariantCulture),
                baseName
            };
        }

        /// <summary>appender の `param` の値</summary>
        /// <param name="appender">appender の要素（null 可）</param>
        /// <param name="name">param の name</param>
        /// <returns>値（無ければ null）</returns>
        private static string ParamOf(XElement appender, string name)
        {
            return (appender == null) ? null : appender.Elements("param")
                .Where(p => (string)p.Attribute("name") == name)
                .Select(p => (string)p.Attribute("value"))
                .FirstOrDefault();
        }

        /// <summary>サイトが書いている最中のファイルを読む（無い・開けなければ null）</summary>
        /// <param name="path">パス</param>
        /// <returns>中身</returns>
        private static string ReadShared(string path)
        {
            try
            {
                if (!File.Exists(path))
                {
                    return null;
                }

                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (StreamReader reader = new StreamReader(fs, Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
            catch (IOException)
            {
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
        }
    }
}
