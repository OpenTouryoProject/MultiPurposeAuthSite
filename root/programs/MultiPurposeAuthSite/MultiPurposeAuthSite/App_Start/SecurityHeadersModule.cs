//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：SecurityHeadersModule
//* クラス日本語名  ：すべての応答に、ブラウザ向けのセキュリティ ヘッダを付ける HTTP モジュール（net48）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#565）
//**********************************************************************************

using System;
using System.Web;

using MultiPurposeAuthSite.Util.IdP;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **すべての応答に、ブラウザ向けのセキュリティ ヘッダを付ける**（#565。`SecurityHeaders`。net10.0 版は `Startup.cs` のミドルウェア）。
    /// </summary>
    /// <remarks>
    /// **`Web.config` の `system.webServer/modules` に、`preCondition` を付けずに登録する**ので、
    /// **静的ファイル（IIS の静的ファイルのハンドラ）の応答でも動く**。
    /// **`Global.asax.cs` の `Application_OnPreSendRequestHeaders` では、静的ファイルの応答に付かなかった**（`RT-565.1` で見つけた）。
    ///
    /// **ヘッダを送る直前（`PreSendRequestHeaders`）に付ける**ので、エラー画面・リダイレクトにも付く。
    /// **枠に入れてよい画面（form_post の応答）は、`FrameOptionsFilter` が応答の印を付ける。**
    /// </remarks>
    public class SecurityHeadersModule : IHttpModule
    {
        /// <summary>初期化</summary>
        /// <param name="context">HttpApplication</param>
        public void Init(HttpApplication context)
        {
            context.PreSendRequestHeaders += SecurityHeadersModule.OnPreSendRequestHeaders;
        }

        /// <summary>破棄</summary>
        public void Dispose() { }

        /// <summary>ヘッダを送る直前：付ける</summary>
        /// <param name="sender">HttpApplication</param>
        /// <param name="e">EventArgs</param>
        private static void OnPreSendRequestHeaders(object sender, EventArgs e)
        {
            HttpContext context = ((HttpApplication)sender).Context;

            if (context == null)
            {
                return;
            }

            HttpResponse response = context.Response;

            SecurityHeaders.Apply(
                name => response.Headers[name],
                (name, value) => response.Headers[name] = value,
                name => response.Headers.Remove(name),
                context.Request.IsSecureConnection,
                context.Request.Url.Host,
                context.Items[SecurityHeaders.FramableItemKey] != null);
        }
    }
}
