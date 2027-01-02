//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：RolesAdminController
//* クラス日本語名  ：RolesAdminのController（テンプレート）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/04/24  西野 大介         新規
//*  2026/11/02  玄人 幸道         ロール詳細が、一覧の途中で消えた利用者で例外にならないようにした（#325）
//*  2026/11/03  玄人 幸道         作成の再表示にモデルを渡す（net10.0 版に揃えた。#294）
//*  2027/01/02  玄人 幸道         管理画面の認可の失敗を、操作ログに残した（#654）
//**********************************************************************************

using MultiPurposeAuthSite.ViewModels;
using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util;
using MultiPurposeAuthSite.Manager;
using MultiPurposeAuthSite.Entity;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Log;

using System.Linq;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Security;
using System.Security.Claims;

using System.Web;
using System.Web.Mvc;
using System.Net.Http;

using Microsoft.Owin.Security;
using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;

using Touryo.Infrastructure.Business.Presentation;

/// <summary>MultiPurposeAuthSite.Controllers</summary>
namespace MultiPurposeAuthSite.Controllers
{
    /// <summary>UsersAdminController</summary>
    //[Authorize(Roles = Const.Role_Admin)] // 切替可能な実装箇所に移動
    public class RolesAdminController : MyBaseMVController
    {
        /// <summary>列挙型</summary>
        public enum EnumAdminMessageId
        {
            /// <summary>DoNotHaveOwnershipOfTheObject</summary>
            DoNotHaveOwnershipOfTheObject,
            /// <summary>AddSuccess</summary>
            AddSuccess,
            /// <summary>EditSuccess</summary>
            EditSuccess,
            /// <summary>DeleteSuccess</summary>
            DeleteSuccess,
            /// <summary>Error</summary>
            Error
        }

        #region 認証・認可系

        /// <summary>
        /// [Authorize(Roles = Const.Role_Admin)]の代替
        /// ※ constructorでは動かないので、このように実装することになった。
        /// </summary>
        private void Authorize()
        {
            if (Config.EnableAdministrationOfUsersAndRoles)
            {
                string uid = User.Identity.GetUserId();

                if (string.IsNullOrWhiteSpace(uid))
                {
                    // 未認証
                    //   **断ったことを、操作ログに残す**（#654。OWASP ASVS 5.0.0 16.3.2）
                    Logging.MyAuthorizationFailureTrace(this.Request.Path.ToString(), Logging.AuthzFailureReason.NotAuthenticated, this.User as ClaimsPrincipal);
                    throw new SecurityException(Resources.AdminController.UnAuthenticate);
                }
                else
                {
                    IList<string> roles = UserManager.GetRoles(User.Identity.GetUserId());
                    if (roles.Any(x => x == Const.Role_SystemAdmin))
                    {
                        return;
                    }
                    else
                    {
                        // 認証されない。
                        //   **断ったことを、操作ログに残す**（#654。OWASP ASVS 5.0.0 16.3.2）
                        Logging.MyAuthorizationFailureTrace(this.Request.Path.ToString(), Logging.AuthzFailureReason.Forbidden, this.User as ClaimsPrincipal);
                        throw new SecurityException(Resources.AdminController.UnAuthorized);
                    }
                }
            }
            else
            {
                // ロックダウンされている。
                //   **断ったことを、操作ログに残す**（#654。OWASP ASVS 5.0.0 16.3.2）
                Logging.MyAuthorizationFailureTrace(this.Request.Path.ToString(), Logging.AuthzFailureReason.LockedDown, this.User as ClaimsPrincipal);
                throw new SecurityException(Resources.AdminController.LockedDown);
            }
        }

        #endregion

        #region constructor

        /// <summary>constructor</summary>
        public RolesAdminController() { }

        #endregion

        #region property (GetOwinContext)

        /// <summary>ApplicationUserManager</summary>
        private ApplicationUserManager UserManager
        {
            get
            {
                return HttpContext.GetOwinContext().GetUserManager<ApplicationUserManager>();
            }
        }

        /// <summary>ApplicationRoleManager</summary>
        private ApplicationRoleManager RoleManager
        {
            get
            {
                return HttpContext.GetOwinContext().GetUserManager<ApplicationRoleManager>();
            }
        }

        /// <summary>ApplicationSignInManager</summary>
        private ApplicationSignInManager SignInManager
        {
            get
            {
                return HttpContext.GetOwinContext().Get<ApplicationSignInManager>();
            }
        }

        /// <summary>AuthenticationManager</summary>
        private IAuthenticationManager AuthenticationManager
        {
            get
            {
                return HttpContext.GetOwinContext().Authentication;
            }
        }

        #endregion

        #region Action Method

        #region Reference

        /// <summary>
        /// ロール一覧表示画面
        /// GET: /RolesAdmin/Index
        /// </summary>
        /// <returns>ActionResult</returns>
        [HttpGet]
        public async Task<ActionResult> Index(EnumAdminMessageId? message)
        {
            this.Authorize();

            // 色々な結果メッセージの設定
            ViewBag.StatusMessage =
                message == EnumAdminMessageId.DoNotHaveOwnershipOfTheObject ? Resources.AdminController.DoNotHaveOwnershipOfTheObject
                : message == EnumAdminMessageId.AddSuccess ? Resources.AdminController.AddSuccess
                : message == EnumAdminMessageId.Error ? Resources.AdminController.Error
                : message == EnumAdminMessageId.EditSuccess ? Resources.AdminController.EditSuccess
                : message == EnumAdminMessageId.DeleteSuccess ? Resources.AdminController.DeleteSuccess
                : "";

            // マルチテナント化 : ASP.NET Identity上に分割キーを渡すI/Fが無いので已む無くSession。
            ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());
            
            // ロール一覧表示
            return View(RoleManager.Roles.AsEnumerable());
        }

        /// <summary>
        /// ロール詳細表示画面
        /// GET: /RolesAdmin/Details/5
        /// </summary>
        /// <param name="id">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        public async Task<ActionResult> Details(string id)
        {
            this.Authorize();

            // ロールを取得
            ApplicationRole role = await RoleManager.FindByIdAsync(id);
            
            // ロールに属するユーザを取得
            List<string> userNames = new List<string>();

            // マルチテナント化 : ASP.NET Identity上に分割キーを渡すI/Fが無いので已む無くSession。
            ApplicationUser temp = await UserManager.FindByIdAsync(User.Identity.GetUserId());
            
            foreach (ApplicationUser user in UserManager.Users.AsEnumerable())
            {
                //　ユーザがロールに属するかどうか。
                //  UserManager.IsInRoleAsync(user.Id, ...) は id で引き直すので、
                //  一覧を取った後で消えた利用者に当たると例外になる（#325。net10.0 版は user を渡すので起きない）。
                if (await HttpContext.GetOwinContext().Get<UserStore>().IsInRoleAsync(user, role.Name))
                {
                    // ロールに含まれるユーザ
                    userNames.Add(user.UserName);
                }
                else
                {
                    // ロールに含まれないユーザ
                }
            }

            // ロール詳細表示
            ViewBag.UserNames = userNames;
            ViewBag.UserCount = userNames.Count();

            return View(role);
        }

        #endregion

        #region Create

        /// <summary>
        /// ロール登録画面（初期表示）
        /// GET: /RolesAdmin/Create
        /// </summary>
        /// <returns>ActionResult</returns>
        [HttpGet]
        public ActionResult Create()
        {
            this.Authorize();
            return View();
        }

        /// <summary>
        /// ロール登録画面（登録処理）
        /// POST: /RolesAdmin/Create
        /// </summary>
        /// <param name="roleViewModel">RolesAdminEditViewModel</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Create(RolesAdminEditViewModel roleViewModel)
        {
            this.Authorize();

            if (ModelState.IsValid)
            {
                // RolesAdminEditViewModelの検証に成功

                // ロールを追加
                ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());
                ApplicationRole role = new ApplicationRole() { Name = roleViewModel.Name };
                IdentityResult result = await RoleManager.CreateAsync(role);

                if (result.Succeeded)
                {
                    // ロールの追加に成功

                    // リダイレクト（一覧へ）
                    return RedirectToAction("Index", new { Message = EnumAdminMessageId.AddSuccess });
                }
                else
                {
                    // ロールの追加に失敗
                    ModelState.AddModelError("", result.Errors.First());
                }
            }
            else
            {
                // RolesAdminEditViewModelの検証に失敗
            }

            // 再表示
            return View(roleViewModel);
        }

        #endregion

        #region Update

        /// <summary>
        /// ロール編集画面（初期表示）
        /// GET: /RolesAdmin/Edit/Admin
        /// </summary>
        /// <param name="id">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        public async Task<ActionResult> Edit(string id)
        {
            this.Authorize();

            // 選択したロールを表示
            ApplicationRole role = await RoleManager.FindByIdAsync(id);

            RolesAdminEditViewModel roleModel = new RolesAdminEditViewModel
            {
                Id = role.Id,
                Name = role.Name
            };

            return View(roleModel);
        }

        /// <summary>
        /// ロール編集画面（更新処理）
        /// POST: /RolesAdmin/Edit/5
        /// </summary>
        /// <param name="roleModel"></param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Edit([Bind(Include = "Id,Name")] RolesAdminEditViewModel roleModel)
        {
            this.Authorize();

            // 選択したロールを更新
            if (ModelState.IsValid)
            {
                // RolesAdminEditViewModelの検証に成功

                // 選択したロールを取得
                ApplicationRole role = await RoleManager.FindByIdAsync(roleModel.Id);


                // 選択したロールを更新
                role.Name = roleModel.Name;
                IdentityResult result = await RoleManager.UpdateAsync(role);

                if (result.Succeeded)
                {
                    // 更新の成功

                    // リダイレクト（一覧へ）
                    return RedirectToAction("Index", new { Message = EnumAdminMessageId.EditSuccess });
                }
                else
                {
                    // 更新の失敗
                    ModelState.AddModelError("", result.Errors.First());
                }
            }
            else
            {
                // RoleViewModelの検証に失敗
            }

            // 再表示
            return View(roleModel);
        }

        #endregion

        #region Delete

        /// <summary>
        /// ロール削除画面（初期表示）
        /// GET: /RolesAdmin/Delete/5
        /// </summary>
        /// <param name="id">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        public async Task<ActionResult> Delete(string id)
        {
            this.Authorize();

            // 選択したロールを表示
            ApplicationRole role = await RoleManager.FindByIdAsync(id);
            
            return View(role);
        }

        /// <summary>
        /// ロール削除画面（削除処理）
        /// POST: /RolesAdmin/Delete/5
        /// </summary>
        /// <param name="id">string</param>
        /// <param name="deleteUser">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Delete(string id, string deleteUser)
        {
            this.Authorize();

            // 選択したロールを削除
            // ロールを取得して削除（少々冗長な気がするが）
            ApplicationRole role = await RoleManager.FindByIdAsync(id);
            IdentityResult result = await RoleManager.DeleteAsync(role);

            if (result.Succeeded)
            {
                // 削除の成功

                // リダイレクト（一覧へ）
                return RedirectToAction("Index", new { Message = EnumAdminMessageId.DeleteSuccess });
            }
            else
            {
                // 削除の失敗
                ModelState.AddModelError("", result.Errors.First());
            }


            // 再表示
            return View();
        }

        #endregion

        #endregion

        #region Dispose

        /// <summary>Dispose</summary>
        /// <param name="disposing">bool</param>
        protected override void Dispose(bool disposing)
        {
            // メンバのdisposingを実装しているらしい。
            if (disposing)
            {
            }

            base.Dispose(disposing);
        }

        #endregion
    }
}