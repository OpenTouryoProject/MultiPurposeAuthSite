//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：Program
//* クラス日本語名  ：Program
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2018/11/30  西野 大介         新規
//*  2026/11/18  玄人 幸道         起動のときの HttpClient にも、時間と大きさの上限（既定の値）を掛けるようにした（#375）
//*  2027/01/02  玄人 幸道         起動のときの HttpClient も、リダイレクトを追わない（OWASP ASVS 5.0.0 15.3.2。#653）
//**********************************************************************************

using System.Net.Http;

using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;

using Touryo.Infrastructure.Framework.Authentication;

namespace MultiPurposeAuthSite
{
    /// <summary>Program</summary>
    public class Program
    {
        /// <summary>
        /// Main（エントリポイント）</summary>
        /// <param name="args">コマンドライン引数</param>
        public static void Main(string[] args)
        {
            // OpenID用
            //   **時間と大きさの上限を掛ける**（#375。**設定を読む前なので既定の値**。`Helper` が設定の値で作り直す）。
            //   **リダイレクトを追わない**（OWASP ASVS 5.0.0 15.3.2。#653。`Helper` が作り直す HttpClient と同じ）。
            //   **失効の確かめは既定（確かめない）**：設定を読む前なので。`Helper` が設定（`CheckCertificateRevocationForIdFederation`。#618）で作り直す。
            OAuth2AndOIDCClient.HttpClient = MultiPurposeAuthSite.Network.OutboundHttpLimits.ApplyDefaults(new HttpClient(
                MultiPurposeAuthSite.Network.OutboundCertificateRevocation.Apply(
                    new HttpClientHandler() { AllowAutoRedirect = false }, false)));

            // BuildWebHostが返すIWebHostをRunする。
            // 呼び出し元スレッドは終了までブロックされる。
            Program.BuildWebHost(args).Run();
        }

        /*
        /// <summary>BuildWebHost</summary>
        /// <param name="args">コマンドライン引数</param>
        /// <returns>IWebHost</returns>
        public static IWebHost BuildWebHost(string[] args)
        {
            // WebHost経由で、IWebHost, IWebHostBuilderにアクセスする。

            return WebHost.CreateDefaultBuilder(args) //  IWebHostBuilderを取得する。
                .UseStartup<Startup>() // IWebHostBuilder.UseStartup<TStartup> メソッドにStartupクラスを指定。
                .Build(); // IWebHostBuilder.Build メソッドでIWebHostクラスインスタンスを返す。
        }
        */

        /// <summary>BuildWebHost</summary>
        /// <param name="args">コマンドライン引数</param>
        /// <returns>IHost</returns>
        public static IHost BuildWebHost(string[] args)
        {
            // WebHost経由で、IWebHost, IWebHostBuilderにアクセスする。
            // Host経由で、IHost, IHostBuilderにアクセスする。

            //return WebHost.CreateDefaultBuilder(args) //  IWebHostBuilderを取得する。
            //    .UseStartup<Startup>() // IWebHostBuilder.UseStartup<TStartup> メソッドにStartupクラスを指定。
            //    .Build(); // IWebHostBuilder.Build メソッドでIWebHostクラスインスタンスを返す。

            return Host.CreateDefaultBuilder(args) // IHostBuilderを取得する。
                .ConfigureWebHostDefaults(webBuilder =>
                {
                    webBuilder.UseStartup<Startup>(); // Startupクラスを指定
                })
                .Build(); // IHostを返す
        }
    }
}
