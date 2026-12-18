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
//*  2026/12/17  玄人 幸道         ヘッダは Startup.cs のミドルウェアで全応答に付け、ここは枠に入れてよい画面に印を付けるだけにした（#565）
//**********************************************************************************

using MultiPurposeAuthSite.Util.IdP;

using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **枠に入れてよい画面（form_post の応答の画面）の応答に、印を付ける**（#475・#565）。
    /// </summary>
    /// <remarks>
    /// どの画面に付けないかは `FrameOptions`（CommonLibrary）。**net48 版も同じ形**（`App_Start/FrameOptionsFilter.cs`）。
    ///
    /// **ヘッダ（`X-Frame-Options`・CSP の `frame-ancestors` ほか）は、すべての応答に `Startup.cs` のミドルウェアが付ける**
    /// （`SecurityHeaders`。#565）。**以前（#475）は、このフィルタが画面にだけ付けていた**ので、静的ファイル・API の応答には付かなかった
    /// （OWASP ASVS 5.0.0 3.4.6）。**付けない画面の判定は画面の名前でしかできない**ので、ここで印（<see cref="SecurityHeaders.FramableItemKey"/>）を付けて渡す。
    ///
    /// **偽造防止の部品は、ヘッダが無ければ `X-Frame-Options: SAMEORIGIN` を足す**（画面を描く途中）。
    /// 印の付いた応答では、ミドルウェアがその値を外す。
    /// </remarks>
    public class FrameOptionsFilter : IResultFilter
    {
        /// <summary>結果の前：付けない画面なら、印を付ける</summary>
        /// <param name="context">ResultExecutingContext</param>
        public void OnResultExecuting(ResultExecutingContext context)
        {
            string viewName = null;

            if (context.Result is ViewResult view)
            {
                viewName = view.ViewName;
            }
            else if (context.Result is PartialViewResult partial)
            {
                viewName = partial.ViewName;
            }
            else
            {
                return;
            }

            if (!FrameOptions.AppliesTo(viewName))
            {
                context.HttpContext.Items[SecurityHeaders.FramableItemKey] = true;
            }
        }

        /// <summary>結果の後：何もしない</summary>
        /// <param name="context">ResultExecutedContext</param>
        public void OnResultExecuted(ResultExecutedContext context) { }
    }
}
