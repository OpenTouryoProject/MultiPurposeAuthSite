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

using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.IdP;

using System.Collections.Generic;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **2FA を求める利用者（`RequireTwoFactorFor`）が 2FA を有効にしていなければ、
    /// 2FA を有効にするまで、管理画面の 2FA の設定へ送る**（#569。OWASP ASVS 5.0.0 6.3.3）。
    /// </summary>
    /// <remarks>
    /// 判定は `TwoFactorRequirement`（CommonLibrary）。**net48 版も同じ形**（`App_Start/TwoFactorEnrollmentFilter.cs`）。
    ///
    /// **サインインの経路（パスワード・ID 連携・外部ログイン）によらず、サインインの後のすべての画面で見る**
    /// （**認可エンドポイント・SAML2 の IdP の口も止める**。パスワードだけのセッションで、RP へ認可を出さない）。
    /// **API のコントローラ（`ControllerBase`）は見ない**（net48 版の Web API と同じ）。
    /// **パスキーでサインインしたセッションは、満たすものとして通す**（チケットのプロパティの印）。
    /// </remarks>
    public class TwoFactorEnrollmentFilter : IAsyncActionFilter
    {
        /// <summary>アクションの前：求めを満たしていなければ、2FA の設定へ送る</summary>
        /// <param name="context">ActionExecutingContext</param>
        /// <param name="next">ActionExecutionDelegate</param>
        /// <returns>Task</returns>
        public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
        {
            //  **画面のコントローラ（`Controller`）だけを見る。** **API のコントローラ（`ControllerBase`。トークン・Discovery・JWKS など）は見ない** —
            //    **ブラウザから Cookie 付きで呼ばれると、Discovery まで 2FA の設定へ送っていた**（RT-569.4 で見つかった）。
            //    **net48 版の API は Web API（`ApiController`）で、MVC のフィルタはもともと掛からない**（両版をそろえる）。
            if (TwoFactorRequirement.IsEffective
                && context.ActionDescriptor is ControllerActionDescriptor action
                && typeof(Controller).IsAssignableFrom(action.ControllerTypeInfo)
                && !TwoFactorRequirement.IsAllowedWhileEnrolling(action.ControllerName, action.ActionName))
            {
                //  **アプリの Cookie でサインインしているときだけ見る**（API の口は Cookie を使わない）。
                AuthenticateResult auth = await context.HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);

                if (auth != null && auth.Succeeded)
                {
                    UserManager<ApplicationUser> userManager =
                        context.HttpContext.RequestServices.GetRequiredService<UserManager<ApplicationUser>>();

                    ApplicationUser user = await userManager.GetUserAsync(auth.Principal);

                    if (user != null)
                    {
                        IList<string> roles = await userManager.GetRolesAsync(user);

                        if (TwoFactorRequirement.AppliesTo(roles)
                            && !TwoFactorRequirement.IsSatisfied(user.TwoFactorEnabled, auth.Properties?.Items))
                        {
                            Logging.MyOperationTrace(string.Format(
                                "{0}({1}) was sent to the two-factor authentication settings, because it is required. ({2}/{3})",
                                user.Id, user.UserName, action.ControllerName, action.ActionName));

                            context.Result = new RedirectToActionResult(
                                "Index", "Manage", new { message = "TwoFactorRequired" });

                            return;
                        }
                    }
                }
            }

            await next();
        }
    }
}
