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
//* クラス名        ：Config
//* クラス日本語名  ：ASP.NET IdentityのConfigクラス（ライブラリ）の 配備・基盤
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/23  玄人 幸道         新規（Config.cs から partial に分割。#294）
//*  2026/11/18  玄人 幸道         要求先の分類ごとのプロキシの組の設定（ProxyFor*）を足した（#406）
//*  2026/11/20  玄人 幸道         jwks_uri が ProxyForClientRegisteredUrls の組を使うようになったことを書いた（#405）
//*  2026/12/17  玄人 幸道         CookieSecurePolicy の既定（空）を強制にし、外すのは sameasrequest だけにした。両版で強制するかを返す CookieSecureRequired を足した（ASVS 5.0.0 3.3.1。#566）
//*  2026/12/17  玄人 幸道         HSTS の max-age と includeSubDomains の設定（HstsMaxAge・HstsIncludeSubDomains）を足した（#565）
//*  2026/12/17  玄人 幸道         CSP の script-src に足す元の設定（ContentSecurityPolicyScriptSrc）を足した（#576）
//*  2027/01/01  玄人 幸道         要求先の分類ごとに、相手の証明書の失効を確かめるかの設定（CheckCertificateRevocationFor*）を足した（#618）
//**********************************************************************************

using MultiPurposeAuthSite.Data;

using System;
using System.Collections.Generic;
using System.Linq;

using Touryo.Infrastructure.Public.Util;

/// <summary>MultiPurposeAuthSite.Co</summary>
namespace MultiPurposeAuthSite.Co
{
    /// <summary>Config（配備・基盤）</summary>
    public partial class Config
    {
        #region Proxy

        /// <summary>
        /// UseInternetProxy
        /// </summary>
        public static bool UseInternetProxy
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("UseInternetProxy"));
            }
        }

        /// <summary>
        /// InternetプロキシURL
        /// </summary>
        public static string InternetProxyURL
        {
            get
            {
                return GetConfigParameter.GetConfigValue("InternetProxyURL");
            }
        }

        /// <summary>
        /// InternetプロキシUID
        /// </summary>
        public static string InternetProxyUID
        {
            get
            {
                return GetConfigParameter.GetConfigValue("InternetProxyUID");
            }
        }

        /// <summary>
        /// InternetプロキシPWD
        /// </summary>
        public static string InternetProxyPWD
        {
            get
            {
                return GetConfigParameter.GetConfigValue("InternetProxyPWD");
            }
        }

        /// <summary>
        /// UseIntranetProxy
        /// </summary>
        public static bool UseIntranetProxy
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("UseIntranetProxy"));
            }
        }

        /// <summary>
        /// IntranetプロキシURL
        /// </summary>
        public static string IntranetProxyURL
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IntranetProxyURL");
            }
        }

        /// <summary>
        /// IntranetプロキシUID
        /// </summary>
        public static string IntranetProxyUID
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IntranetProxyUID");
            }
        }

        /// <summary>
        /// IntranetプロキシPWD
        /// </summary>
        public static string IntranetProxyPWD
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IntranetProxyPWD");
            }
        }

        /// <summary>
        /// UseDebugProxy
        /// </summary>
        public static bool UseDebugProxy
        {
            get
            {
                return Convert.ToBoolean(GetConfigParameter.GetConfigValue("UseDebugProxy"));
            }
        }

        /// <summary>
        /// DebugProxyURL
        /// </summary>
        public static string DebugProxyURL
        {
            get
            {
                return GetConfigParameter.GetConfigValue("DebugProxyURL");
            }
        }

        /// <summary>
        /// DebugProxyUID
        /// </summary>
        public static string DebugProxyUID
        {
            get
            {
                return GetConfigParameter.GetConfigValue("DebugProxyUID");
            }
        }

        /// <summary>
        /// DebugProxyPWD
        /// </summary>
        public static string DebugProxyPWD
        {
            get
            {
                return GetConfigParameter.GetConfigValue("DebugProxyPWD");
            }
        }

        /// <summary>**ID 連携の上流・自己テスト（共有の HttpClient）が使うプロキシの組**（`Internet`・`Intranet`・`Debug`・`None`。未設定は `Intranet`。#406）</summary>
        /// <remarks>**ID 連携の上流の `jwks_uri`（`IdFederationJwks`）もこの組を使う。** クライアントが登録した `jwks_uri` は `ProxyForClientRegisteredUrls`（#405。以前はこの組）。</remarks>
        public static string ProxyForIdFederation
        {
            get
            {
                return GetConfigParameter.GetConfigValue("ProxyForIdFederation");
            }
        }

        /// <summary>**RP が登録した URL（`sector_identifier_uri`・`jwks_uri`・外部の `request_uri`）が使うプロキシの組**（未設定は `Intranet`。#406・#405）</summary>
        /// <remarks>**`jwks_uri` もこの組を使う**（#405。以前は `ProxyForIdFederation`）。設定のプロキシが無いときも、OS の既定のプロキシは使わない（`OutboundUrlPolicy` が接続の時点のアドレスを判定するため。#376）。</remarks>
        public static string ProxyForClientRegisteredUrls
        {
            get
            {
                return GetConfigParameter.GetConfigValue("ProxyForClientRegisteredUrls");
            }
        }

        /// <summary>**Back-Channel Logout の POST が使うプロキシの組**（未設定は `Intranet`。#406）</summary>
        public static string ProxyForBackChannelLogout
        {
            get
            {
                return GetConfigParameter.GetConfigValue("ProxyForBackChannelLogout");
            }
        }

        /// <summary>**外部ログイン（Google・Microsoft）が使うプロキシの組**（未設定は `Internet`。#406）</summary>
        public static string ProxyForExternalLogin
        {
            get
            {
                return GetConfigParameter.GetConfigValue("ProxyForExternalLogin");
            }
        }

        /// <summary>**ID 連携の上流・自己テスト（共有の HttpClient）で、相手の証明書の失効を確かめるか**（`true` だけが確かめる。未設定は確かめない。#618）</summary>
        /// <remarks>読み方と分類の表は `OutboundCertificateRevocation`。**確かめると、失効した証明書と、失効の状態が分からない証明書（CRL・OCSP に届かない網、失効の情報を出さない社内の CA）の相手には繋がらない。**</remarks>
        public static string CheckCertificateRevocationForIdFederation
        {
            get
            {
                return GetConfigParameter.GetConfigValue("CheckCertificateRevocationForIdFederation");
            }
        }

        /// <summary>**RP が登録した URL（`sector_identifier_uri`・`jwks_uri`・外部の `request_uri`）で、相手の証明書の失効を確かめるか**（未設定は確かめない。#618）</summary>
        public static string CheckCertificateRevocationForClientRegisteredUrls
        {
            get
            {
                return GetConfigParameter.GetConfigValue("CheckCertificateRevocationForClientRegisteredUrls");
            }
        }

        /// <summary>**Back-Channel Logout の POST で、相手の証明書の失効を確かめるか**（未設定は確かめない。#618）</summary>
        public static string CheckCertificateRevocationForBackChannelLogout
        {
            get
            {
                return GetConfigParameter.GetConfigValue("CheckCertificateRevocationForBackChannelLogout");
            }
        }

        /// <summary>**外部ログイン（Google・Microsoft）で、相手の証明書の失効を確かめるか**（未設定は確かめない。#618）</summary>
        public static string CheckCertificateRevocationForExternalLogin
        {
            get
            {
                return GetConfigParameter.GetConfigValue("CheckCertificateRevocationForExternalLogin");
            }
        }

        #endregion

        #region CORS

        /// <summary>CORS で追加して許可するオリジン（任意。#265）</summary>
        /// <remarks>
        /// **空でよい。** 既定では、**構成ファイルに登録された public クライアントの
        /// `redirect_uri_*` からオリジンを導く**（`CmnEndpoints.GetCorsAllowedOrigins`）。
        /// **ここは、その導出で拾えないものを足すための口**である。
        ///
        /// **区切りは空白かカンマ。** 値はオリジン（`https://host:port`）で書く。
        /// **末尾の `/` は付けない**（CORS の比較はオリジン同士で、パスを含まない）。
        ///
        /// **`*` は書かないこと。** 書いても拒否する（`ProductionCheck` が警告する）。
        /// </remarks>
        public static string CorsAllowedOrigins
        {
            get
            {
                return GetConfigParameter.GetConfigValue("CorsAllowedOrigins");
            }
        }

        #endregion

        #region .NET Core
        
        #region セッション

        /// <summary>セッションの置き場（net10.0 版だけ。#256）</summary>
        /// <remarks>
        /// **`mem`（既定） / `sql` / `redis`。**
        /// **書かなければ `mem`**（＝ 従来どおり。プロセス内のメモリ）。
        ///
        /// **net48 版は読まない。** あちらは `Web.config` の `sessionState` で選ぶ。
        ///
        /// | 値 | 置き場 | 複数インスタンス |
        /// |---|---|---|
        /// | `mem` | プロセス内 | **共有されない**（単一インスタンス向け） |
        /// | `sql` | SQL Server のテーブル | 共有される。`Create_SessionCache.sql` を流しておく |
        /// | `redis` | Redis | 共有される。**`UserStoreType` の方言に依らない** |
        ///
        /// **`UserStoreType` と同じ流儀**にしてある（`EnumSessionStoreType`）。
        /// **Oracle / PostgreSQL 用の `IDistributedCache` は標準に無い**ので、
        /// **それらのストアで複数インスタンスにするなら `redis` を使う。**
        /// </remarks>
        public static EnumSessionStoreType SessionStoreType
        {
            get
            {
                // **キーが無いと null が返る。** `UserStoreType` と違い、
                //   **このキーは雛形以外では無いことがある**（既存の配備）ので、
                //   そのまま `ToUpper()` すると、起動時に落ちる。
                string sessionStoreType = GetConfigParameter.GetConfigValue("SessionStoreType");

                switch ((sessionStoreType ?? "").ToUpper())
                {
                    case "MEM":
                        return EnumSessionStoreType.Memory;
                    case "SQL":
                        return EnumSessionStoreType.SqlServer;
                    case "REDIS":
                        return EnumSessionStoreType.Redis;
                    default:
                        // **書かなければプロセス内**（＝ 従来どおり）。
                        return EnumSessionStoreType.Memory;
                }
            }
        }

        /// <summary>セッションの置き場への接続文字列（net10.0 版だけ。#256）</summary>
        /// <remarks>
        /// **`SessionStoreType` で意味が変わる。**
        ///
        /// | `SessionStoreType` | 書くもの |
        /// |---|---|
        /// | `mem` | **要らない**（読まない） |
        /// | `sql` | **SQL Server の接続文字列。** `ConnectionString_SQL` と同じでよいが、別の DB にもできる |
        /// | `redis` | **Redis の接続文字列**（`localhost:6379` など） |
        ///
        /// **`UserStoreType` のように方言ごとに分けていない**のは、
        /// **`SessionStoreType` が置き場を一意に決める**ためである。
        /// </remarks>
        public static string SessionStoreConnectionString
        {
            get
            {
                return GetConfigParameter.GetConfigValue("SessionStoreConnectionString");
            }
        }

        #endregion

        #region データ保護の鍵

        /// <summary>
        /// DataProtection の鍵の置き場（#251。C-13）
        /// </summary>
        /// <remarks>
        /// **net10.0 版だけで使う。** net48 版は machineKey の話で、別。
        ///
        /// **指定しなければ、従来どおり `%LOCALAPPDATA%` 配下**（コンテナでは揮発）。
        /// **指定すると、そこに鍵リングを置く**ので、
        /// **再起動やコンテナの作り直しでもサインインが切れない。**
        ///
        /// **鍵そのものは書かない**（net48 の `machineKey` との違い）。
        /// **鍵は自動生成・自動ローテーションされる。共有するのは置き場である。**
        ///
        /// **効くのは「画面のセッション」**（認証 Cookie / AntiForgery /
        /// メール確認・パスワード リセットのリンク）。
        /// **access_token / id_token・PPID・認可コード・refresh_token には影響しない。**
        ///
        /// **鍵リングは平文の XML。** 置き場の保護は運用側の責任。
        /// </remarks>
        public static string DataProtectionKeyPath
        {
            get
            {
                return GetConfigParameter.GetConfigValue("DataProtectionKeyPath");
            }
        }

        #endregion

        #region HTTPS・逆プロキシ（#279）

        //  **本番でだけ有効にしたい設定を「コメントアウトして置いておく」と、
        //    環境を移すときにソースを書き換えることになる。**
        //    Open棟梁 の MVC_Sample に倣い、設定で切り替える形にした（#279 / 上流 #541・#549）。
        //
        //  **いずれも net10.0 版だけの設定である。**
        //    net48 版は `Web.config` の `<httpCookies>` / `<rewrite>` などで行う。
        //    **`_app.config` にキーを置いていない**のは、`DataProtectionKeyPath`（#251）と同じ理由。
        //
        //  **既定値は、いずれも従来どおりの動作**である。

        /// <summary>HTTP を HTTPS へリダイレクトするか（#279）</summary>
        /// <remarks>
        /// **既定は off。** 平文 HTTP で動かす環境（疎通確認や、
        /// TLS を前段のリバース プロキシで終端する構成）でリダイレクトすると、
        /// **到達できなくなる**ため。TLS を自分で終端するなら `on` にする。
        ///
        /// **on にするだけでは足りない。リダイレクト先のポートも要る。**
        /// 決められないと、ミドルウェアは警告を出すだけで素通りする。
        /// </remarks>
        public static bool UseHttpsRedirection
        {
            get
            {
                return (GetConfigParameter.GetConfigValue("UseHttpsRedirection") ?? "")
                    .ToLower() == "on";
            }
        }

        /// <summary>Cookie に Secure 属性を必ず付けるか（#279・#566）</summary>
        /// <remarks>
        /// **設定キーは `CookieSecurePolicy`。** **既定（空）と `always` は強制する。外すのは `sameasrequest` だけ**（要求に合わせる）。
        ///
        /// **#566 で既定を強制にした**（OWASP ASVS 5.0.0 3.3.1。以前は `always` のときだけ強制し、空は各 Cookie の設定に従った）。
        /// **強制すると、Cookie の名前に `__Host-` の接頭辞も付く**（<see cref="CookieSecureRequired"/>・<see cref="PrefixedCookieName"/>）。
        /// **平文 HTTP の環境で強制すると、Cookie が送られずサインインできなくなる**
        /// （AntiForgery の Cookie も返らないので、
        /// 症状は「サインイン画面は出るが POST が 400」になる）。**平文 HTTP で動かすなら `sameasrequest` にする。**
        /// </remarks>
        public static bool CookieSecurePolicyAlways
        {
            get
            {
                return (GetConfigParameter.GetConfigValue("CookieSecurePolicy") ?? "")
                    .Trim().ToLower() != "sameasrequest";
            }
        }

        /// <summary>Cookie に Secure 属性を必ず付ける配備か（両版。#566）</summary>
        /// <remarks>
        /// **net10.0 版は <see cref="CookieSecurePolicyAlways"/>（設定キー `CookieSecurePolicy`）、
        /// net48 版は `Web.config` の `<httpCookies requireSSL="true">` で決まる。**
        /// **true なら、Cookie の名前に `__Host-` の接頭辞を付ける**（<see cref="PrefixedCookieName"/>。ASVS 5.0.0 3.3.3）。
        /// **`__Host-` は、`Secure` 付き・`Path=/`・`Domain` なしでなければ、ブラウザが捨てる**（RFC 6265bis §4.1.3.2）ので、
        /// 強制しない配備（平文 HTTP）では付けない。
        /// </remarks>
        public static bool CookieSecureRequired
        {
            get
            {
#if NETFX
                //  **`HttpCookie` は、作ったときに `<httpCookies>` の既定（`requireSSL`）を `Secure` に入れる**ので、それを読む
                //  （設定の節を直に読むには System.Configuration の参照が要る）。`Web.config` を変えるとアプリが再起動するので、控えてよい。
                return Config.RequireSslOfHttpCookies.Value;
#else
                return Config.CookieSecurePolicyAlways;
#endif
            }
        }

        /// <summary>HSTS（`Strict-Transport-Security`）の max-age（秒。#565）</summary>
        /// <remarks>
        /// **設定キーは `HstsMaxAge`。既定（空）は 31536000（1 年）**（OWASP ASVS 5.0.0 3.4.1 は 1 年以上を求める）。
        /// **0 で付けない**（配備の側（IIS・リバース プロキシ）で付けるときなど）。読めない値は既定。
        /// **https の応答だけ、ループバック（localhost）でないホストに付ける**（`SecurityHeaders`）。
        /// **ブラウザは max-age の間、そのホスト名を https だけで開く**（サイトを戻してもブラウザに残る）。
        /// </remarks>
        public static long HstsMaxAge
        {
            get
            {
                return Config.ParseHstsMaxAge(GetConfigParameter.GetConfigValue("HstsMaxAge"));
            }
        }

        /// <summary>`HstsMaxAge` の値を読む（#565。単体テストで測る）</summary>
        /// <param name="text">設定の値</param>
        /// <returns>max-age（秒）。**空・読めない値・負の値は既定（1 年）**</returns>
        public static long ParseHstsMaxAge(string text)
        {
            long value;

            return long.TryParse((text ?? "").Trim(), out value) && value >= 0 ? value : Config.DefaultHstsMaxAge;
        }

        /// <summary>HSTS の max-age の既定（1 年）</summary>
        public const long DefaultHstsMaxAge = 31536000;

        /// <summary>HSTS に includeSubDomains を付けるか（#565）</summary>
        /// <remarks>
        /// **設定キーは `HstsIncludeSubDomains`。既定（空）と `on` は付ける。外すのは `off` だけ**（OWASP ASVS 5.0.0 3.4.1 の L2）。
        /// **付けると、配備したホスト名のすべてのサブドメインも https だけで開かれる。** http でしか動かないサブドメインが在る配備は `off` にする。
        /// </remarks>
        public static bool HstsIncludeSubDomains
        {
            get
            {
                return Config.ParseHstsIncludeSubDomains(GetConfigParameter.GetConfigValue("HstsIncludeSubDomains"));
            }
        }

        /// <summary>`HstsIncludeSubDomains` の値を読む（#565。単体テストで測る）</summary>
        /// <param name="text">設定の値</param>
        /// <returns>付けるなら true（**外すのは `off` だけ**。大文字小文字と前後の空白は問わない）</returns>
        public static bool ParseHstsIncludeSubDomains(string text)
        {
            return (text ?? "").Trim().ToLower() != "off";
        }

        /// <summary>
        /// **CSP の `script-src 'self'` の後ろに足す元**（#576）。
        /// </summary>
        /// <remarks>
        /// **設定キーは `ContentSecurityPolicyScriptSrc`。既定（空）は足さない**（`script-src 'self'` だけ）。
        /// **画面に、ほかのオリジンのスクリプト（解析のタグなど）を足した配備のための設定**で、空白で区切って書く（`https://cdn.example.com 'sha256-…'`）。
        /// **`script-src` を外す口は無い**（OWASP ASVS 5.0.0 3.4.3。弱める分岐を増やさない）。
        /// **足せるのは、https のホストの元と、ハッシュの元だけ**（`ParseContentSecurityPolicyScriptSrc`）。
        /// **`'unsafe-inline'`・`'unsafe-eval'`・`*`・`data:` などを書いても捨てる**（足すことで、実質的に外せないようにする。別モデルのレビューの指摘）。
        /// </remarks>
        public static string ContentSecurityPolicyScriptSrc
        {
            get
            {
                return Config.ParseContentSecurityPolicyScriptSrc(GetConfigParameter.GetConfigValue("ContentSecurityPolicyScriptSrc"));
            }
        }

        /// <summary>`ContentSecurityPolicyScriptSrc` の値を読む（#576。単体テストで測る）</summary>
        /// <param name="text">設定の値</param>
        /// <returns>
        /// 空白で区切った元のうち、**足してよいもの**を 1 つの空白でつないだ値（無ければ空）。
        /// **足してよいのは、https のホストの元（`https://cdn.example.com`・`https://*.example.com/js/`）と、
        /// ハッシュの元（`'sha256-…'`・`'sha384-…'`・`'sha512-…'`）だけ**（CSP Level 3 §2.3.1 の host-source・hash-source）。
        /// **ほかは捨てる**：`'unsafe-inline'`・`'unsafe-eval'`・`'unsafe-hashes'`・`'strict-dynamic'`・`'nonce-…'`（決まった値の nonce は意味が無い）、
        /// `*`・スキームだけの元（`data:`・`https:` など）・http のホスト、「;」「,」を含むもの（ほかの指令・方針を足させない。§2.2.1）
        /// </returns>
        public static string ParseContentSecurityPolicyScriptSrc(string text)
        {
            List<string> sources = new List<string>();

            foreach (string token in (text ?? "").Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (Config.ScriptSrcHostSource.IsMatch(token) || Config.ScriptSrcHashSource.IsMatch(token))
                {
                    sources.Add(token);
                }
            }

            return string.Join(" ", sources);
        }

        /// <summary>足してよい https のホストの元（ホストの名前は必須。先頭のラベルだけ `*.` を許す。ポートとパスは任意）</summary>
        private static readonly System.Text.RegularExpressions.Regex ScriptSrcHostSource =
            new System.Text.RegularExpressions.Regex(
                @"\Ahttps://(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::[0-9]{1,5})?(?:/[A-Za-z0-9\-._~%!$&()*+=:@/]*)?\z",
                System.Text.RegularExpressions.RegexOptions.CultureInvariant);

        /// <summary>足してよいハッシュの元</summary>
        private static readonly System.Text.RegularExpressions.Regex ScriptSrcHashSource =
            new System.Text.RegularExpressions.Regex(
                @"\A'sha(?:256|384|512)-[A-Za-z0-9+/\-_]+={0,2}'\z",
                System.Text.RegularExpressions.RegexOptions.CultureInvariant);

#if NETFX
        /// <summary>`Web.config` の `<httpCookies requireSSL>`（#566）</summary>
        private static readonly Lazy<bool> RequireSslOfHttpCookies =
            new Lazy<bool>(() => new System.Web.HttpCookie("mpas_require_ssl_probe").Secure);
#endif

        /// <summary>転送ヘッダ（X-Forwarded-Proto / -For）を取り込むか（#279）</summary>
        /// <remarks>
        /// **リバース プロキシで TLS を終端すると、アプリから見た接続は HTTP になる。**
        /// 利用者のブラウザは HTTPS で繋いでいるのに `Request.IsHttps` は false のままで、
        /// **Secure 属性が付かず、生成する絶対 URL も http になる。**
        ///
        /// **既定は off。** 素の HTTP で動かす環境では、
        /// **転送ヘッダを誰でも付けられる（＝ クライアントが詐称できる）**ため。
        /// </remarks>
        public static bool UseForwardedHeaders
        {
            get
            {
                return (GetConfigParameter.GetConfigValue("UseForwardedHeaders") ?? "")
                    .ToLower() == "on";
            }
        }

        /// <summary>信用する前段のアドレス（#279。カンマ区切り。空なら範囲を制限しない）</summary>
        /// <remarks>
        /// **既定ではループバックからの転送しか信用しない。**
        /// コンテナや Kubernetes では前段が別アドレスになるため、
        /// **指定しないとヘッダが黙って捨てられ、何も起きない。**
        /// **「on にしたのに直らない」の原因はほぼこれである。**
        /// </remarks>
        public static string ForwardedHeadersKnownProxies
        {
            get
            {
                return GetConfigParameter.GetConfigValue("ForwardedHeadersKnownProxies");
            }
        }

        #endregion

        #endregion
    }
}