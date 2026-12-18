//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：FrameOptionsFilter
//* クラス日本語名  ：画面の応答に、枠への埋め込みを防ぐヘッダを付けるグローバル フィルタ
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/05  玄人 幸道         新規（#475）
//*  2026/12/17  玄人 幸道         ヘッダは SecurityHeadersModule で全応答に付け、ここは枠に入れてよい画面に印を付けるだけにした（#565）
//**********************************************************************************

using MultiPurposeAuthSite.Util.IdP;

using System.Web.Mvc;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **枠に入れてよい画面（form_post の応答の画面）の応答に、印を付ける**（#475・#565）。
    /// </summary>
    /// <remarks>
    /// どの画面に付けないかは `FrameOptions`（CommonLibrary）。**net10.0 版も同じ形**（`FrameOptionsFilter`）。
    ///
    /// **ヘッダ（`X-Frame-Options`・CSP の `frame-ancestors` ほか）は、すべての応答に `SecurityHeadersModule` が付ける**
    /// （`SecurityHeaders`。#565）。**以前（#475）は、このフィルタが画面にだけ付けていた**ので、
    /// 静的ファイル・API の応答には付かなかった（OWASP ASVS 5.0.0 3.4.6）。
    /// **付けない画面の判定は画面の名前でしかできない**ので、ここで印（<see cref="SecurityHeaders.FramableItemKey"/>）を付けて渡す。
    ///
    /// **偽造防止の部品（`AntiForgeryConfig`）は、`X-Frame-Options` を付けないようにしてある**（`Global.asax.cs`）。
    /// </remarks>
    public class FrameOptionsFilter : ActionFilterAttribute
    {
        /// <summary>結果の前：付けない画面なら、印を付ける</summary>
        /// <param name="filterContext">ResultExecutingContext</param>
        public override void OnResultExecuting(ResultExecutingContext filterContext)
        {
            if (filterContext.IsChildAction)
            {
                return;
            }

            ViewResultBase view = filterContext.Result as ViewResultBase;

            if (view != null && !FrameOptions.AppliesTo(view.ViewName))
            {
                filterContext.HttpContext.Items[SecurityHeaders.FramableItemKey] = true;
            }
        }
    }
}
