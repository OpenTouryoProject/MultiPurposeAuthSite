//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：TwoFactorEnrollmentFilter
//* クラス日本語名  ：2FA を求める利用者を、2FA を有効にするまで 2FA の設定へ送るグローバル フィルタ
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#569）
//**********************************************************************************

using MultiPurposeAuthSite.Entity;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Manager;
using MultiPurposeAuthSite.Util.IdP;

using System.Collections.Generic;
using System.Security.Principal;
using System.Web;
using System.Web.Mvc;
using System.Web.Routing;

using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **2FA を求める利用者（`RequireTwoFactorFor`）が 2FA を有効にしていなければ、
    /// 2FA を有効にするまで、管理画面の 2FA の設定へ送る**（#569。OWASP ASVS 5.0.0 6.3.3）。
    /// </summary>
    /// <remarks>
    /// 判定は `TwoFactorRequirement`（CommonLibrary）。**net10.0 版も同じ形**（`TwoFactorEnrollmentFilter`）。
    ///
    /// **サインインの経路（パスワード・ID 連携・外部ログイン）によらず、サインインの後のすべての画面で見る**
    /// （**認可エンドポイント・SAML2 の IdP の口も止める**）。
    /// **net48 版には、パスキー（WebAuthn）のサインインが無い**（#137）ので、パスキーの印は見ない。
    /// **MVC 5 のフィルタは同期なので、ASP.NET Identity 2 の同期の版（`FindById`・`GetRoles`）で引く。**
    /// </remarks>
    public class TwoFactorEnrollmentFilter : ActionFilterAttribute
    {
        /// <summary>アクションの前：求めを満たしていなければ、2FA の設定へ送る</summary>
        /// <param name="filterContext">ActionExecutingContext</param>
        public override void OnActionExecuting(ActionExecutingContext filterContext)
        {
            if (filterContext.IsChildAction || !TwoFactorRequirement.IsEffective)
            {
                return;
            }

            string controller = filterContext.ActionDescriptor.ControllerDescriptor.ControllerName;
            string action = filterContext.ActionDescriptor.ActionName;

            if (TwoFactorRequirement.IsAllowedWhileEnrolling(controller, action))
            {
                return;
            }

            //  **アプリの Cookie でサインインしているときだけ見る**（2FA の途中の Cookie などは見ない）。
            IIdentity identity = filterContext.HttpContext.User?.Identity;

            if (identity == null || !identity.IsAuthenticated
                || identity.AuthenticationType != DefaultAuthenticationTypes.ApplicationCookie)
            {
                return;
            }

            ApplicationUserManager userManager =
                filterContext.HttpContext.GetOwinContext().GetUserManager<ApplicationUserManager>();

            string userId = identity.GetUserId();
            ApplicationUser user = string.IsNullOrEmpty(userId) ? null : userManager.FindById(userId);

            if (user == null)
            {
                return;
            }

            IList<string> roles = userManager.GetRoles(user.Id);

            if (TwoFactorRequirement.AppliesTo(roles)
                && !TwoFactorRequirement.IsSatisfied(user.TwoFactorEnabled, null))
            {
                Logging.MyOperationTrace(string.Format(
                    "{0}({1}) was sent to the two-factor authentication settings, because it is required. ({2}/{3})",
                    user.Id, user.UserName, controller, action));

                filterContext.Result = new RedirectToRouteResult(new RouteValueDictionary()
                {
                    { "controller", "Manage" },
                    { "action", "Index" },
                    { "message", "TwoFactorRequired" }
                });
            }
        }
    }
}
