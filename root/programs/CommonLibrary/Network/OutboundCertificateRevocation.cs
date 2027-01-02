//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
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
//* クラス名        ：OutboundCertificateRevocation
//* クラス日本語名  ：OP が外へ出す要求で、相手の証明書の失効を確かめるか（#618）
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/01  玄人 幸道         新規（#618）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

using System;
using System.Net.Http;
#if NETCORE
using System.Security.Cryptography.X509Certificates;
#endif

namespace MultiPurposeAuthSite.Network
{
    /// <summary>
    /// **OP が外へ出す要求（HTTPS）で、相手の TLS の証明書の失効を確かめるか**（#618）
    /// </summary>
    /// <remarks>
    /// **要求先の分類ごとに、設定で選ぶ**（分類は `ProxyFor*` と同じ。#406。表は `13_CONFIGURATION.md`）。
    /// **既定はどれも確かめない**（以前の振る舞い。.NET の既定）。
    ///
    /// | 分類 | 設定 | HttpClient |
    /// |---|---|---|
    /// | ID 連携の上流・自己テスト | `CheckCertificateRevocationForIdFederation` | 共有（`Helper`） |
    /// | RP が登録した URL | `CheckCertificateRevocationForClientRegisteredUrls` | 専用（`OutboundUrlPolicy`） |
    /// | Back-Channel Logout | `CheckCertificateRevocationForBackChannelLogout` | 専用（`BackChannelLogout`） |
    /// | 外部ログイン（と、使われていない `WebAPIHelper`） | `CheckCertificateRevocationForExternalLogin` | 認証の部品の handler（`CreateExternalLoginHandler`） |
    ///
    /// - **値は `true` だけが確かめる。** 空・`false`・読めない値は確かめない（既定）
    /// - **確かめると、失効した証明書の相手には繋がらない**（`AuthenticationException`。net10.0 は理由に `Revoked` が出る）。
    ///   **失効の状態が分からない相手**（CRL・OCSP に届かない網、社内の CA が失効の情報を出さない証明書）**にも繋がらない**（推測。.NET の既定の振る舞い）
    /// - **自己署名の証明書（localhost の開発用の証明書など、それ自体がルートの証明書）は、確かめても繋がる**（ルートは失効を確かめない）
    /// - **手で確かめたこと（両版の handler・E2E の上流）と、測っていないことは `14_TESTING.md` の #618 の節**
    /// - **失効の問い合わせの分の時間は、要求の上限（`OutboundHttpLimits`。#375）の中で使う**
    /// - **起動の直後に一時的に使う HttpClient（`Program.Main`・`Global.asax`）には掛けない**（設定を読む前。`Helper` の HttpClient に置き換わる）
    /// </remarks>
    public static class OutboundCertificateRevocation
    {
        /// <summary>ID 連携の上流・自己テスト（共有の HttpClient）で確かめるか</summary>
        public static bool ForIdFederation
        {
            get { return OutboundCertificateRevocation.Parse(Config.CheckCertificateRevocationForIdFederation); }
        }

        /// <summary>RP が登録した URL（`OutboundUrlPolicy`）で確かめるか</summary>
        public static bool ForClientRegisteredUrls
        {
            get { return OutboundCertificateRevocation.Parse(Config.CheckCertificateRevocationForClientRegisteredUrls); }
        }

        /// <summary>Back-Channel Logout で確かめるか</summary>
        public static bool ForBackChannelLogout
        {
            get { return OutboundCertificateRevocation.Parse(Config.CheckCertificateRevocationForBackChannelLogout); }
        }

        /// <summary>外部ログイン（Google・Microsoft）で確かめるか</summary>
        public static bool ForExternalLogin
        {
            get { return OutboundCertificateRevocation.Parse(Config.CheckCertificateRevocationForExternalLogin); }
        }

        /// <summary>設定の値を読む</summary>
        /// <param name="value">設定の値</param>
        /// <returns>`true`（大文字小文字・前後の空白を問わない）だけが true</returns>
        public static bool Parse(string value)
        {
            return string.Equals((value ?? "").Trim(), "true", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>handler に、失効を確かめるかを掛ける</summary>
        /// <param name="handler">作った直後の handler（net48 の WebRequestHandler も）</param>
        /// <param name="check">確かめるか</param>
        /// <returns>同じ handler</returns>
        public static HttpClientHandler Apply(HttpClientHandler handler, bool check)
        {
            handler.CheckCertificateRevocationList = check;
            return handler;
        }

#if NETCORE
        /// <summary>handler に、失効を確かめるかを掛ける</summary>
        /// <param name="handler">作った直後の handler</param>
        /// <param name="check">確かめるか</param>
        /// <returns>同じ handler</returns>
        /// <remarks>**`SocketsHttpHandler` は、TLS の設定（`SslOptions`）の失効の確かめ方で選ぶ**（`HttpClientHandler.CheckCertificateRevocationList` の true は `Online` と同じ）</remarks>
        public static SocketsHttpHandler Apply(SocketsHttpHandler handler, bool check)
        {
            handler.SslOptions.CertificateRevocationCheckMode = check ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
            return handler;
        }
#endif

        /// <summary>外部ログイン（Google・Microsoft）の、プロバイダへの要求（トークン・ユーザー情報）の handler を作る</summary>
        /// <returns>handler（net48 は `WebRequestHandler`）</returns>
        /// <remarks>
        /// **プロキシの組は設定 `ProxyForExternalLogin` で選ぶ**（既定 `Internet`。#406）。**組のプロキシが無ければ OS の既定のプロキシ、`None` なら直接。**
        /// **失効の確かめは `CheckCertificateRevocationForExternalLogin`**（#618）。
        /// **以前は、両版のサイトが、それぞれの起動の処理で作っていた**（#618 で、ここに寄せた）。
        /// </remarks>
        public static HttpClientHandler CreateExternalLoginHandler()
        {
            EnumProxyType proxyType = CreateProxy.ForExternalLogin;

#if NETCORE
            HttpClientHandler handler = new HttpClientHandler()
#else
            WebRequestHandler handler = new WebRequestHandler()
#endif
            {
                Proxy = CreateProxy.GetProxy(proxyType),
                UseProxy = CreateProxy.UsesProxy(proxyType)
            };

            return OutboundCertificateRevocation.Apply(handler, OutboundCertificateRevocation.ForExternalLogin);
        }
    }
}
