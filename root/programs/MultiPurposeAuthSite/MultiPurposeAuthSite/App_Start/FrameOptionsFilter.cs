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

using System.Web;
using System.Web.Mvc;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **画面の応答に、枠への埋め込みを防ぐヘッダ（`X-Frame-Options`・CSP の `frame-ancestors`）を付ける**（#475）。
    /// </summary>
    /// <remarks>
    /// 何を・なぜ付けるか、どの画面に付けないかは `FrameOptions`（CommonLibrary）。**net10.0 版も同じ形**（`FrameOptionsFilter`）。
    ///
    /// **アクションの前に付け、付けない画面（form_post の応答の画面）だけ、結果の前に外す。**
    /// **結果の前に付けると、例外のフィルタ（`HandleErrorAttribute`）が返すエラー画面に付かない**
    /// （例外の結果は、結果のフィルタを通らずに描かれる）。
    ///
    /// **偽造防止の部品（`AntiForgeryConfig`）は、このヘッダを付けないようにしてある**（`Global.asax.cs`）。
    /// 部品は `AddHeader` で足すので、両方が付けると `X-Frame-Options` が 2 つになる。
    /// </remarks>
    public class FrameOptionsFilter : ActionFilterAttribute
    {
        /// <summary>アクションの前：付ける</summary>
        /// <param name="filterContext">ActionExecutingContext</param>
        public override void OnActionExecuting(ActionExecutingContext filterContext)
        {
            if (filterContext.IsChildAction)
            {
                return;
            }

            HttpResponseBase response = filterContext.HttpContext.Response;

            if (string.IsNullOrEmpty(response.Headers[Const.HeaderXFrameOptions]))
            {
                response.Headers[Const.HeaderXFrameOptions] = Const.XFrameOptionsSameOrigin;
            }

            response.Headers[Const.HeaderContentSecurityPolicy] =
                FrameOptions.ContentSecurityPolicy(response.Headers[Const.HeaderContentSecurityPolicy]);
        }

        /// <summary>結果の前：付けない画面なら、付けたものを外す</summary>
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
                HttpResponseBase response = filterContext.HttpContext.Response;

                //  **このフィルタが付けた値のときだけ外す**（ほかが決めた値は残す）。
                if (response.Headers[Const.HeaderXFrameOptions] == Const.XFrameOptionsSameOrigin)
                {
                    response.Headers.Remove(Const.HeaderXFrameOptions);
                }

                if (response.Headers[Const.HeaderContentSecurityPolicy] == Const.CspFrameAncestorsSelf)
                {
                    response.Headers.Remove(Const.HeaderContentSecurityPolicy);
                }
            }
        }
    }
}
