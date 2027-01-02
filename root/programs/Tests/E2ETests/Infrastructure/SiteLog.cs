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
//*  2026/12/31  玄人 幸道         IdP の役が読めない要求を断った行を、受けた値の指紋で引く口（UnreadableSaml2RequestAsync）を足し、行を探す処理を FindLineAsync に分けた（#636）
//*  2027/01/02  玄人 幸道         ID 連携の上流の口がリダイレクトし、部品が辿った応答を断った行を、上流の鍵で引き、部品の文言で理由を見分ける口（RedirectedIdFederationAsync）を足した（#658）
//*  2027/01/02  玄人 幸道         その口を、応答を読めなかった行も引く IdFederationResponseRefusalAsync にした（#653。共有の HttpClient がリダイレクトを追わなくなった）
//*  2027/01/02  玄人 幸道         外の値の改行で、操作ログに偽の行が入ったかを読む口（ForgedLineAsync）を足した（#657）
//*  2027/01/02  玄人 幸道         認証の失敗の行を、利用者と理由で引く AuthenticationFailureAsync を追加（行を引く鍵を複数にした。#654）
//*  2027/01/02  玄人 幸道         認可の失敗の行を、利用者と資源で引く AuthorizationFailureAsync を追加（#654）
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
    /// - **IdP の役が読めない要求を断った行**は、要求に ID が無いので、**受けた `SAMLRequest` の値の指紋で引く**（#636）。
    ///   書式は `SamlProviders.CmnEndpoints.UnreadableRequestTrace`、指紋は `CmnEndpoints.RequestFingerprintOf`（変えるなら、両方を直す）
    /// - **ログを読めない配備**（構成・ファイルが無い、別の機械のサイト）**では、`Readable` が false になる。**
    ///   呼ぶ側は、理由の確かめだけを観測に落とす（断ったことの検証は残す）
    ///
    /// ※ 読んだ行をそのままコンソール・報告に出さない（利用者の値を含みうる）。返すのは理由の名前だけ。
    /// </remarks>
    public static class SiteLog
    {
        /// <summary>ID 連携の ACS が断ったときの行の先頭（`CmnSaml2Response.IdFederationNotAcceptedTrace`）</summary>
        public const string IdFederationNotAccepted = "The SAML2 ID federation was not accepted.";

        /// <summary>認証の失敗の行の目印（`Logging.AuthenticationFailedMarker` と同じ文言。#654）</summary>
        public const string AuthenticationFailed = "Authentication failed [";

        /// <summary>認可の失敗の行の目印（`Logging.AuthorizationFailedMarker` と同じ文言。#654）</summary>
        public const string AuthorizationFailed = "Authorization failed [";

        /// <summary>IdP の役が読めない要求を断ったときの行の先頭（`SamlProviders.CmnEndpoints.UnreadableRequestTrace`。#636）</summary>
        public const string Saml2RequestUnreadable = "The SAML2 request could not be read, so no response is returned.";

        /// <summary>ID 連携（OIDC）の上流への要求を、部品が `InvalidOperationException` で断った行の目印（両版の `AccountController.IdFederation.cs`。#658）</summary>
        public const string IdFederationFrameworkRefused = "of the ID federation was refused by the framework (InvalidOperationException)";

        /// <summary>ID 連携（OIDC）の上流の Token・UserInfo の応答を読めなかった行の目印（両版の `AccountController.IdFederation.cs`。#653）</summary>
        public const string IdFederationResponseUnreadable = "response of the ID federation could not be read";

        /// <summary>部品（OpenTouryo#889 の `OAuth2AndOIDCClient`）が、辿った応答を断ったときの例外の文言の先頭（#658）</summary>
        public const string FollowedRedirect = "The HttpClient followed a redirect from the endpoint URL.";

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
            //  **`request: <ID>]` で閉じて探す**（ID の前方一致で、ほかの要求の行を拾わない）。
            Refusal found = await SiteLog.FindLineAsync(config, SiteLog.IdFederationNotAccepted, "request: " + requestId + "]");

            if (found.Code != null)
            {
                Match m = new Regex(@"\[code: ([A-Za-z]+),").Match(found.Code);
                found.Code = m.Success ? m.Groups[1].Value : "（理由の名前が読めない行）";
            }

            return found;
        }

        /// <summary>
        /// IdP の役（`/saml2request`）が、読めない要求を断った行を、受けた `SAMLRequest` の値の指紋で引く（#636）。
        /// </summary>
        /// <param name="config">テスト対象のサイトの構成ファイル</param>
        /// <param name="samlRequest">送った `SAMLRequest` の値（URL の符号化を戻したもの。サイトが受ける値）</param>
        /// <returns>読んだ結果（行が在れば `Code` は `Unreadable`、無ければ null）</returns>
        public static async Task<Refusal> UnreadableSaml2RequestAsync(AppConfig config, string samlRequest)
        {
            Refusal found = await SiteLog.FindLineAsync(config, SiteLog.Saml2RequestUnreadable,
                "[request: " + SiteLog.Saml2RequestFingerprintOf(samlRequest) + "]");

            if (found.Code != null)
            {
                found.Code = "Unreadable";
            }

            return found;
        }

        /// <summary>
        /// ID 連携（OIDC）の上流の Token・UserInfo の口の応答を、下流が断った行を、上流の鍵で引く（#658・#653）。
        /// </summary>
        /// <param name="config">テスト対象のサイトの構成ファイル</param>
        /// <param name="upstreamKey">上流の行の鍵</param>
        /// <returns>読んだ結果（行が在れば `Code` は、応答を読めなかったなら `Unreadable`、部品が辿った応答を断ったなら `Redirected`、部品のほかの例外なら `Other`。無ければ null）</returns>
        /// <remarks>
        /// 書式は両版の `AccountController.IdFederation.cs` の `InvalidOperationException` の `catch`（変えるなら、両方を直す）。
        /// **同じ型の例外は、リダイレクトのほかでも出る**ので、行の目印だけで決めず、**部品の文言（`FollowedRedirect`）まで照らす**（部品の文言が変わったら、ここを直す）。
        /// **#653 で共有の HttpClient がリダイレクトを追わなくなったので、3xx は「読めない応答」（`Unreadable`）になる。**
        /// </remarks>
        public static async Task<Refusal> IdFederationResponseRefusalAsync(AppConfig config, string upstreamKey)
        {
            string key = "[upstream: " + upstreamKey + "]";
            Refusal found = await SiteLog.FindLineAsync(config, SiteLog.IdFederationResponseUnreadable, key);

            if (found.Code != null)
            {
                found.Code = "Unreadable";
                return found;
            }

            if (!found.Readable)
            {
                return found;
            }

            found = await SiteLog.FindLineAsync(config, SiteLog.IdFederationFrameworkRefused, key);

            if (found.Code != null)
            {
                found.Code = found.Code.Contains(SiteLog.FollowedRedirect) ? "Redirected" : "Other";
            }

            return found;
        }

        /// <summary>
        /// 操作ログに、外の値の改行で分かれた偽の行が在るかを読む（#657）
        /// </summary>
        /// <param name="config">テスト対象のサイトの構成ファイル</param>
        /// <param name="forgedMarker">偽の行にだけ現れる文字列（値の改行の後ろに入れたもの）</param>
        /// <param name="realPart">本物の行に現れる文字列（値の改行の前にあるもの）</param>
        /// <returns>読んだ結果（**`forgedMarker` を含み、`realPart` を含まない行が在れば `Code` は `Forged`**。無ければ null）</returns>
        /// <remarks>
        /// **行が分かれていなければ、`forgedMarker` は本物の行の中（`realPart` と同じ行）にしか現れない。**
        /// 行は応答の前に書かれるので、待たずに読む（無いことを確かめるため）。
        /// </remarks>
        public static Task<Refusal> ForgedLineAsync(AppConfig config, string forgedMarker, string realPart)
        {
            string why;
            List<string> files = SiteLog.OperationLogFiles(config, out why);

            if (files == null)
            {
                return Task.FromResult(new Refusal() { Readable = false, WhyUnreadable = why });
            }

            bool anyRead = false;

            foreach (string file in files)
            {
                string text = SiteLog.ReadShared(file);

                if (text == null)
                {
                    continue;
                }

                anyRead = true;

                if (text.Split('\n').Any(l => l.Contains(forgedMarker) && !l.Contains(realPart)))
                {
                    return Task.FromResult(new Refusal() { Readable = true, Code = "Forged" });
                }
            }

            return Task.FromResult(anyRead
                ? new Refusal() { Readable = true, Code = null }
                : new Refusal() { Readable = false, WhyUnreadable = "操作ログのファイルが無いか、開けない" });
        }

        /// <summary>
        /// 認証の失敗の行（`Logging.MyAuthenticationFailureTrace`）を、利用者で引き、`手段/理由` を返す（#654）。
        /// </summary>
        /// <param name="config">テスト対象のサイトの構成ファイル</param>
        /// <param name="userName">居る利用者の利用者名（`user: {Id}({名前}),` で引く）か、居ない利用者の入れた値（`entered: "…"` で引く）</param>
        /// <param name="known">居る利用者か</param>
        /// <param name="reason">この理由の行だけを引く（null なら最後の行）</param>
        /// <returns>読んだ結果（行が在れば `Code` は `手段/理由`、無ければ null）</returns>
        /// <remarks>**名前はこの回だけの値にする**（並べて走るほかのテストの行と混ざらない）。</remarks>
        public static async Task<Refusal> AuthenticationFailureAsync(AppConfig config, string userName, bool known, string reason = null)
        {
            List<string> keys = new List<string>()
            {
                known ? "(" + userName + "), " : "user: (unknown), entered: \"" + userName + "\""
            };

            if (reason != null)
            {
                keys.Add("reason: " + reason + ", user: ");
            }

            Refusal found = await SiteLog.FindLineAsync(config, SiteLog.AuthenticationFailed, keys.ToArray());

            if (found.Code != null)
            {
                Match m = new Regex(@"\[method: ([a-z0-9_]+), reason: ([a-z_]+),").Match(found.Code);
                found.Code = m.Success ? m.Groups[1].Value + "/" + m.Groups[2].Value : "（手段と理由が読めない行）";
            }

            return found;
        }

        /// <summary>
        /// 認可の失敗の行（`Logging.MyAuthorizationFailureTrace`）を、利用者と資源で引き、理由を返す（#654）。
        /// </summary>
        /// <param name="config">テスト対象のサイトの構成ファイル</param>
        /// <param name="userName">サインインした利用者の利用者名（この回だけの値にする）</param>
        /// <param name="resource">資源（要求のパス）に含まれる文字列</param>
        /// <returns>読んだ結果（行が在れば `Code` は理由、無ければ null）</returns>
        public static async Task<Refusal> AuthorizationFailureAsync(AppConfig config, string userName, string resource)
        {
            Refusal found = await SiteLog.FindLineAsync(config, SiteLog.AuthorizationFailed,
                "(" + userName + "), from: ", resource);

            if (found.Code != null)
            {
                Match m = new Regex(@"\[resource: [^,]*, reason: ([a-z_]+),").Match(found.Code);
                found.Code = m.Success ? m.Groups[1].Value : "（理由が読めない行）";
            }

            return found;
        }

        /// <summary>受けた `SAMLRequest` の値の指紋（UTF-8 の SHA-256 の先頭 16 文字。小文字の 16 進。`CmnEndpoints.RequestFingerprintOf` と同じ。#636）</summary>
        /// <param name="samlRequest">値（null は空）</param>
        /// <returns>指紋</returns>
        /// <remarks>**実装側の部品は使わず、System.Security.Cryptography だけで組む**（`Saml2` と同じ考え）。</remarks>
        public static string Saml2RequestFingerprintOf(string samlRequest)
        {
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(samlRequest ?? ""));
                return string.Concat(hash.Take(8).Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
            }
        }

        /// <summary>操作ログから、目印と鍵の両方を含む最後の行を探す（書かれるまで少し待つ）</summary>
        /// <param name="config">テスト対象のサイトの構成ファイル</param>
        /// <param name="marker">行の目印（行の先頭の文言）</param>
        /// <param name="keys">どの要求の行かを決める鍵（**すべてを含む行**を探す。#654 で複数にした）</param>
        /// <returns>読んだ結果（**行が在れば `Code` に行そのものを入れて返す**。呼ぶ側が理由の名前に変える）</returns>
        private static async Task<Refusal> FindLineAsync(AppConfig config, string marker, params string[] keys)
        {
            string why;
            List<string> files = SiteLog.OperationLogFiles(config, out why);

            if (files == null)
            {
                return new Refusal() { Readable = false, WhyUnreadable = why };
            }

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

                    string line = text.Split('\n').LastOrDefault(l => l.Contains(marker) && keys.All(k => l.Contains(k)));

                    if (line != null)
                    {
                        return new Refusal() { Readable = true, Code = line };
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
