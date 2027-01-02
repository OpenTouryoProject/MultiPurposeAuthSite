//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：LoggedAuthorizeAttribute
//* クラス日本語名  ：ロールが足りずに断った要求を、操作ログに残す Authorize 属性
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/02  玄人 幸道         新規（#654）
//**********************************************************************************

using MultiPurposeAuthSite.Log;

using System.Security.Claims;
using System.Web.Mvc;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **サインインしているが、ロールが足りずに断った要求を、操作ログに残す**（#654。OWASP ASVS 5.0.0 16.3.2）。
    /// </summary>
    /// <remarks>
    /// 断り方は `AuthorizeAttribute` のまま（401 で、サインインの画面へ送る）。
    /// **サインインしていない要求は書かない**（保護したどの画面でも起きるので、行が増えるだけ）。
    /// **net10.0 版は、認証 Cookie の拒否の事象（`OnRedirectToAccessDenied`）で同じ行を書く**（`Startup.cs`）。
    /// </remarks>
    public class LoggedAuthorizeAttribute : AuthorizeAttribute
    {
        /// <summary>断ったとき：サインインしていれば、操作ログに残してから断る</summary>
        /// <param name="filterContext">AuthorizationContext</param>
        protected override void HandleUnauthorizedRequest(System.Web.Mvc.AuthorizationContext filterContext)
        {
            ClaimsPrincipal principal = filterContext.HttpContext.User as ClaimsPrincipal;

            if (principal != null && principal.Identity != null && principal.Identity.IsAuthenticated)
            {
                Logging.MyAuthorizationFailureTrace(filterContext.HttpContext.Request.Path,
                    Logging.AuthzFailureReason.Forbidden, principal);
            }

            base.HandleUnauthorizedRequest(filterContext);
        }
    }
}
