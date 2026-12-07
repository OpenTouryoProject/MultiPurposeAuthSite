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
//* クラス名        ：StartupHook / AcceptAnyClientCertificate
//* クラス日本語名  ：E2E 専用 : net10.0 版に、テストのときだけクライアント証明書を受け付けさせる（#226）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/22  玄人 幸道         新規（#226 : mTLS の経路を E2E で確かめる）
//*  2026/11/10  玄人 幸道         スタブ（ASPNETCORE_ENVIRONMENT=Stub）でも効くようにした（外の RP から MTLS を通すため。#351）
//*  2026/11/27  玄人 幸道         環境変数 MPAS_TEST_UI_CULTURE があれば、既定の表示の言語と書式をその言語にする（英語の OS の GitHub Actions のランナーでも E2E を日本語の画面で回すため。#348）
//*  2026/12/07  玄人 幸道         コメントの Open棟梁 のサンプルの名前を Samples4SpRp に直した（OpenTouryo#750。#491）
//**********************************************************************************

using System;
using System.Globalization;
using System.IO;
using System.Runtime.Loader;

using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;

[assembly: HostingStartup(typeof(MultiPurposeAuthSite.Tests.MtlsTestHook.AcceptAnyClientCertificate))]

/// <summary>
/// DOTNET_STARTUP_HOOKS の入口（名前空間なし・この名前であることが決まり）
/// </summary>
/// <remarks>
/// **アプリのコードを変えずに、テストのときだけ Kestrel の HTTPS の既定を変える**（#226）。
///   1. test.ps1 -Launch が、起動するサイトにだけ DOTNET_STARTUP_HOOKS でこの DLL を渡す
///   2. ここで、自分を名前で解決できるようにし、ASPNETCORE_HOSTINGSTARTUPASSEMBLIES に自分を足す
///   3. AcceptAnyClientCertificate（IHostingStartup）が、Kestrel の設定を足す
///
/// **Development とスタブ（Stub）以外では何もしない。** 発行元を問わずに証明書を受け付けるので、
/// 本番の構成で読まれることがあってはならない（アプリは Subject だけで照合するため）。
///
/// **スタブ（`container\Stub\`）は、パラメタで選んだときだけ、これを読む**（#351。既定は読まない）。
/// 外の RP（OpenTouryo の Samples4SpRp など）から、`tls_client_auth` と証明書に紐付くトークンを通すため。
/// </remarks>
internal class StartupHook
{
    /// <summary>Main の前に呼ばれる</summary>
    public static void Initialize()
    {
        // **テストの環境の名前だけで効く**（Development は E2E、Stub はスタブ。#351）
        string environment = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");

        if (!string.Equals(environment, "Development", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(environment, "Stub", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("[MtlsTestHook] ASPNETCORE_ENVIRONMENT が Development・Stub ではないので、何もしない。");
            return;
        }

        // **表示の言語（#348）**：test.ps1 が MPAS_TEST_UI_CULTURE（ja-JP）を渡したときだけ、既定の言語と書式を替える。
        //   **net10.0 版は要求の言語を見ず、OS の表示言語で画面を出す**（リソースの既定は英語、日本語は .ja.resx）。
        //   **E2E は画面の文言を日本語で見分ける**ので、英語の OS（GitHub Actions のランナー）でも日本語にそろえる。
        //   **渡さなければ何もしない**（スタブ #351 などは、これまでどおり OS の言語）。
        string culture = Environment.GetEnvironmentVariable("MPAS_TEST_UI_CULTURE");

        if (!string.IsNullOrEmpty(culture))
        {
            CultureInfo c = CultureInfo.GetCultureInfo(culture);
            CultureInfo.DefaultThreadCurrentCulture = c;
            CultureInfo.DefaultThreadCurrentUICulture = c;
            CultureInfo.CurrentCulture = c;
            CultureInfo.CurrentUICulture = c;
            Console.WriteLine("[MtlsTestHook] 表示の言語と書式を {0} にする（テスト専用。#348）", c.Name);
        }

        string self = typeof(StartupHook).Assembly.Location;
        string name = Path.GetFileNameWithoutExtension(self);

        // IHostingStartup は名前で読まれる。アプリの deps.json に無いので、ここで解決させる。
        AssemblyLoadContext.Default.Resolving += (context, assemblyName) =>
            assemblyName.Name == name ? context.LoadFromAssemblyPath(self) : null;

        const string key = "ASPNETCORE_HOSTINGSTARTUPASSEMBLIES";
        string current = Environment.GetEnvironmentVariable(key);
        Environment.SetEnvironmentVariable(key,
            string.IsNullOrEmpty(current) ? name : current + ";" + name);

        Console.WriteLine("[MtlsTestHook] クライアント証明書を受け付ける（テスト専用。E2E #226・スタブ #351）");
    }
}

namespace MultiPurposeAuthSite.Tests.MtlsTestHook
{
    /// <summary>Kestrel に、発行元を問わずクライアント証明書を受け付けさせる</summary>
    /// <remarks>
    /// ・ClientCertificateMode.AllowCertificate : 要求はするが、無くても通す（他のテストに影響しない）
    /// ・AllowAnyClientCertificate : 自己署名の証明書を通す（既定ではチェーンの検証で TLS が切れる）
    /// ・CheckCertificateRevocation = false : 自己署名の証明書には失効の情報が無い
    /// </remarks>
    public class AcceptAnyClientCertificate : IHostingStartup
    {
        /// <summary>Configure</summary>
        /// <param name="builder">IWebHostBuilder</param>
        public void Configure(IWebHostBuilder builder)
        {
            builder.ConfigureKestrel(options => options.ConfigureHttpsDefaults(https =>
            {
                https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
                https.AllowAnyClientCertificate();
                https.CheckCertificateRevocation = false;
            }));
        }
    }
}
