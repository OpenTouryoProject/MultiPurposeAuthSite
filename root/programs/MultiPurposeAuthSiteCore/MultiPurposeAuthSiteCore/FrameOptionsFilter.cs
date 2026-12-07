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
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **画面の応答に、枠への埋め込みを防ぐヘッダ（`X-Frame-Options`・CSP の `frame-ancestors`）を付ける**（#475）。
    /// </summary>
    /// <remarks>
    /// 何を・なぜ付けるか、どの画面に付けないかは `FrameOptions`（CommonLibrary）。**net48 版も同じ形**（`App_Start/FrameOptionsFilter.cs`）。
    ///
    /// **アクションの前に付け、付けない画面（form_post の応答の画面）だけ、結果の前に外す**（net48 版に揃えた）。
    ///
    /// **以前は、偽造防止の部品の既定に任せていた。** 部品は、**偽造防止の Cookie を新しく作った応答にだけ** `X-Frame-Options` を付けるので、
    /// **サインインの画面で Cookie ができた後の画面（同意の画面など）には付いていなかった**（#475）。
    /// **部品は、ヘッダが既に在れば足さない**ので、重ならない。
    /// </remarks>
    public class FrameOptionsFilter : IActionFilter, IResultFilter
    {
        /// <summary>アクションの前：付ける</summary>
        /// <param name="context">ActionExecutingContext</param>
        public void OnActionExecuting(ActionExecutingContext context)
        {
            IHeaderDictionary headers = context.HttpContext.Response.Headers;

            if (string.IsNullOrEmpty(headers[Const.HeaderXFrameOptions]))
            {
                headers[Const.HeaderXFrameOptions] = Const.XFrameOptionsSameOrigin;
            }

            headers[Const.HeaderContentSecurityPolicy] =
                FrameOptions.ContentSecurityPolicy(headers[Const.HeaderContentSecurityPolicy]);
        }

        /// <summary>アクションの後：何もしない</summary>
        /// <param name="context">ActionExecutedContext</param>
        public void OnActionExecuted(ActionExecutedContext context) { }

        /// <summary>結果の前：付けない画面なら、付けたものを外す</summary>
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
                IHeaderDictionary headers = context.HttpContext.Response.Headers;

                //  **このフィルタが付けた値のときだけ外す**（ほかが決めた値は残す）。
                if (headers[Const.HeaderXFrameOptions] == Const.XFrameOptionsSameOrigin)
                {
                    headers.Remove(Const.HeaderXFrameOptions);
                }

                if (headers[Const.HeaderContentSecurityPolicy] == Const.CspFrameAncestorsSelf)
                {
                    headers.Remove(Const.HeaderContentSecurityPolicy);
                }
            }
        }

        /// <summary>結果の後：何もしない</summary>
        /// <param name="context">ResultExecutedContext</param>
        public void OnResultExecuted(ResultExecutedContext context) { }
    }
}
