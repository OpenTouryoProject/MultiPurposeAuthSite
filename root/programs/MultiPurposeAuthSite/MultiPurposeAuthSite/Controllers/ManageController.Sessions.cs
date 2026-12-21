//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：ManageController
//* クラス日本語名  ：ManageのController のサインインしているセッション
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/21  玄人 幸道         新規（サインインしているセッションの一覧と、個々に終える・ほかのすべてを終える操作。OWASP ASVS 5.0.0 7.5.2。#579）
//**********************************************************************************

/*
サインインしているセッションの一覧・終了を担うManageControllerの一部
*/

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Entity;
using MultiPurposeAuthSite.ViewModels;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.IdP;

using System.Linq;
using System.Collections.Generic;
using System.Threading.Tasks;

using System.Web.Mvc;

using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;

using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite.Controllers
{
    // **ManageController のサインインしているセッション**（partial。本体は ManageController.cs）
    public partial class ManageController
    {
        #region Sessions

        /// <summary>
        /// サインインしているセッションの一覧（#579）
        /// GET: /Manage/Sessions
        /// </summary>
        /// <param name="message">ManageMessageId</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **利用者が、どの端末でサインインしているかを見て、個々に終える画面である**（OWASP ASVS 5.0.0 7.5.2）。
        /// **STS 専用モードでも開く**（セッションは MPAS の状態。同意の一覧と同じ）。
        /// </remarks>
        [HttpGet]
        public async Task<ActionResult> Sessions(EnumManageMessageId? message)
        {
            ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());

            ViewBag.StatusMessage =
                message == EnumManageMessageId.EndSessionSuccess ? Resources.ManageController.EndSessionSuccess
                : message == EnumManageMessageId.EndOtherSessionsSuccess ? Resources.ManageController.EndOtherSessionsSuccess
                : "";

            return View(this.SessionsModelOf(user));
        }

        /// <summary>一覧の画面のモデルを作る（#579）</summary>
        /// <param name="user">ApplicationUser</param>
        /// <returns>ManageSessionsViewModel</returns>
        private ManageSessionsViewModel SessionsModelOf(ApplicationUser user)
        {
            string current = System.Web.HttpContextBaseExtensions.GetOwinContext(HttpContext).Get<string>(UserSessionProvider.CurrentKey);

            List<UserSessionViewModel> sessions = UserSessionProvider.GetAliveByUser(user.Id, user.SecurityStamp)
                .Select(x => new UserSessionViewModel()
                {
                    Handle = UserSessionProvider.HandleOf(x.Id),
                    CreatedDate = x.CreatedDate,
                    LastUsedDate = x.LastUsedDate,
                    UserAgent = x.UserAgent,
                    IpAddress = x.IpAddress,
                    IsCurrent = x.Id == current
                }).ToList();

            return new ManageSessionsViewModel() { Sessions = sessions };
        }

        /// <summary>
        /// セッションを 1 つ終える（#579）
        /// POST: /Manage/EndSession
        /// </summary>
        /// <param name="handle">記録の手がかり（`UserSessionProvider.HandleOf`）</param>
        /// <param name="password">今のパスワード</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **その端末のセッションの記録を消す**（次の要求で、その端末のチケットは断られる）。**SecurityStamp は変えない**ので、ほかの端末のセッションと refresh_token は残る（人の判断）。
        /// **いまのセッションを選んだら、サインアウトと同じになる**（記録が消え、次の要求でサインインの画面へ送られる）。
        /// **終える前に、今のパスワードを確かめる**（OWASP ASVS 5.0.0 7.5.2「having authenticated again with at least one factor」。#568 のパスキーの削除と同じく、パスワードを持たない利用者は断る）。
        /// </remarks>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> EndSession(string handle, string password)
        {
            ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());

            string error = await this.CheckPasswordForEditingAsync(user, password);
            if (error != null)
            {
                ModelState.AddModelError("", error);
                return View("Sessions", this.SessionsModelOf(user));
            }

            if (UserSessionProvider.EndOfUser(user.Id, handle))
            {
                Logging.MyOperationTrace(string.Format("{0}({1}) has ended own sign-in session.", user.Id,
                    LogSanitizer.Sanitize(user.UserName ?? "", Const.LogDetailMaxLength)));
            }

            return RedirectToAction("Sessions", new { Message = EnumManageMessageId.EndSessionSuccess });
        }

        /// <summary>
        /// ほかのすべてのセッションを終える（#579）
        /// POST: /Manage/EndOtherSessions
        /// </summary>
        /// <param name="password">今のパスワード</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **SecurityStamp を変え、いまのセッションだけをサインインし直す**（OWASP ASVS 5.0.0 7.4.5。管理者の `EndSessions` と同じ仕組み）。
        /// **SecurityStamp を変えるので、発行済みの refresh_token も失効する**（乗っ取られたと思ったときの操作）。
        /// ほかの記録は消す（残しても、SecurityStamp が合わないので断られる）。
        /// **終える前に、今のパスワードを確かめる**（OWASP ASVS 5.0.0 7.5.2）。
        /// </remarks>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> EndOtherSessions(string password)
        {
            ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());

            string error = await this.CheckPasswordForEditingAsync(user, password);
            if (error != null)
            {
                ModelState.AddModelError("", error);
                return View("Sessions", this.SessionsModelOf(user));
            }

            string current = System.Web.HttpContextBaseExtensions.GetOwinContext(HttpContext).Get<string>(UserSessionProvider.CurrentKey);

            await UserManager.UpdateSecurityStampAsync(user.Id);
            await this.ReSignInAsync();

            UserSessionProvider.DeleteOthersOfUser(user.Id, current);

            Logging.MyOperationTrace(string.Format("{0}({1}) has ended own other sign-in sessions.", user.Id,
                LogSanitizer.Sanitize(user.UserName ?? "", Const.LogDetailMaxLength)));

            return RedirectToAction("Sessions", new { Message = EnumManageMessageId.EndOtherSessionsSuccess });
        }

        #endregion
    }
}
