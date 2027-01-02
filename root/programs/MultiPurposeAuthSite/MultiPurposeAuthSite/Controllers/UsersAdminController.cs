//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：UsersAdminController
//* クラス日本語名  ：UsersAdminのController（テンプレート）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/04/24  西野 大介         新規
//*  2026/10/01  玄人 幸道         利用者名とメアドを別の項目として扱うようにした（#151 の段階 3）
//*  2026/11/03  玄人 幸道         作成の再表示にモデルを渡す（net10.0 版に揃えた。#294）
//*  2026/11/03  玄人 幸道         画面からの更新も、競合したら読み直して、変えた項目だけを当て直す（#331）
//*  2026/12/10  玄人 幸道         編集で入力の検証に失敗したら、リダイレクトせずに、入力した値と項目ごとのエラーを付けて出し直す（#517）
//*  2026/12/18  玄人 幸道         管理者が、利用者のすべてのセッションを終える操作（POST /UsersAdmin/EndSessions）を足した（OWASP ASVS 5.0.0 7.4.5。#568）
//*  2026/12/18  玄人 幸道         EndSessions のログの利用者名を LogSanitizer に通した（#568 の別モデルのレビュー）
//*  2026/12/21  玄人 幸道         利用者の詳細に、サインインしているセッションの一覧と、1 つを終える操作（POST /UsersAdmin/EndSession）を足し、すべてを終える操作で記録も消すようにした（OWASP ASVS 5.0.0 7.4.5。#579）
//*  2026/12/31  玄人 幸道         利用者の一括取り込み（GET・POST /UsersAdmin/Import）を足した（ID 連携の上流の利用者の事前の登録。#640）
//*  2027/01/02  玄人 幸道         管理画面の認可の失敗を、操作ログに残した（#654）
//**********************************************************************************

using MultiPurposeAuthSite.ViewModels;
using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;

using Touryo.Infrastructure.Public.Log;
using MultiPurposeAuthSite.Util;
using MultiPurposeAuthSite.Util.IdP;
using MultiPurposeAuthSite.Manager;
using MultiPurposeAuthSite.Entity;

using System.Linq;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Security;
using System.Security.Claims;

using System.Web;
using System.Web.Mvc;

using Microsoft.Owin.Security;
using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;

using Touryo.Infrastructure.Business.Presentation;

/// <summary>MultiPurposeAuthSite.Controllers</summary>
namespace MultiPurposeAuthSite.Controllers
{
    /// <summary>UsersAdminController</summary>
    //[Authorize(Roles = Const.Role_Admin)] // 切替可能な実装箇所に移動
    public class UsersAdminController : MyBaseMVController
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
            /// <summary>EndSessionsSuccess（#568）</summary>
            EndSessionsSuccess,
            /// <summary>EndSessionSuccess（#579）</summary>
            EndSessionSuccess,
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

        /// <summary>利用可能なロールのみを返す。</summary>
        /// <returns>利用可能なロールの一覧</returns>
        private List<ApplicationRole> GetSelectableRoles()
        {
            List<ApplicationRole> selectableRoles = new List<ApplicationRole>();
            
            foreach (ApplicationRole role in RoleManager.Roles)
            {
                selectableRoles.Add(role);
            }

            return selectableRoles;
        }

        #endregion

        #region constructor

        /// <summary>constructor</summary>
        public UsersAdminController() { }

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
        /// ユーザ一覧表示画面
        /// GET: /UsersAdmin/Index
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
                : message == EnumAdminMessageId.EndSessionsSuccess ? Resources.AdminController.EndSessionsSuccess
                : message == EnumAdminMessageId.EndSessionSuccess ? Resources.AdminController.EndSessionSuccess
                : "";

            // ユーザ一覧表示
            // マルチテナント化 : ASP.NET Identity上に分割キーを渡すI/Fが無いので已む無くSession。
            ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());
            
            // Usersへのアクセスを非同期化出来ず
            UsersAdminSearchViewModel model = new UsersAdminSearchViewModel
            {
                UserNameforSearch = "",
                Users = UserManager.Users.AsEnumerable()
            };

            return View(model);
        }

        /// <summary>
        /// ユーザ一覧表示画面
        /// GET: /UsersAdmin/List
        /// </summary>
        /// <returns>ActionResult</returns>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public ActionResult List(UsersAdminSearchViewModel model)
        {
            this.Authorize();

            // ユーザ一覧表示
            // ASP.NET Identity上に検索条件を渡すI/Fが無いので已む無くSession。
            Session["SearchConditionOfUsers"] = model.UserNameforSearch; // ユーザ一覧の検索条件

            // Usersへのアクセスを非同期化出来ず
            model.Users = UserManager.Users.AsEnumerable();

            return View("Index", model);
        }

        /// <summary>
        /// ユーザ詳細表示画面
        /// GET: /UsersAdmin/Details/5
        /// </summary>
        /// <param name="id">string</param>
        /// <returns>>ActionResultを非同期に返す</returns>
        [HttpGet]
        public async Task<ActionResult> Details(string id)
        {
            this.Authorize();

            // ユーザの取得
            ApplicationUser user = await UserManager.FindByIdAsync(id);
            
            // ユーザ詳細表示
            ViewBag.RoleNames = await UserManager.GetRolesAsync(user.Id);

            // **サインインしているセッション**（#579。OWASP ASVS 5.0.0 7.4.5。記録の識別子そのものは出さない）
            ViewBag.Sessions = UserSessionProvider.GetAliveByUser(user.Id, user.SecurityStamp)
                .Select(x => new UserSessionViewModel()
                {
                    Handle = UserSessionProvider.HandleOf(x.Id),
                    CreatedDate = x.CreatedDate,
                    LastUsedDate = x.LastUsedDate,
                    UserAgent = x.UserAgent,
                    IpAddress = x.IpAddress
                }).ToList();

            return View(user);
        }

        #endregion

        #region Create

        /// <summary>
        /// ユーザ登録画面（初期表示）
        /// GET: /UsersAdmin/Create
        /// </summary>
        /// <returns>ActionResult</returns>
        [HttpGet]
        public ActionResult Create()
        {
            this.Authorize();

            ViewBag.RoleId = new SelectList(this.GetSelectableRoles(), "Name", "Name");

            return View();
        }

        /// <summary>
        /// ユーザ登録画面（登録処理）
        /// POST: /UsersAdmin/Create
        /// </summary>
        /// <param name="userViewModel">RegisterViewModel</param>
        /// <param name="selectedRoles">string[]</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [ValidateAntiForgeryToken] // 追加
        public async Task<ActionResult> Create(
            AccountRegisterViewModel userViewModel, params string[] selectedRoles)
        {
            this.Authorize();

            if (ModelState.IsValid)
            {
                // RegisterViewModelの検証に成功

                // 認証された（管理者）ユーザを取得
                ApplicationUser adminUser = await UserManager.FindByIdAsync(User.Identity.GetUserId());

                // 作成されたユーザ
                ApplicationUser user = null;

                // （一般）ユーザを作成
                //   **利用者名とメアドの両方を渡す**（#151 の段階 3）。
                //   以前はどちらか一方を利用者名にして、もう一方を捨てていた。
                //   **利用者名に `@` は使えない**（サインインの入力がどちらなのか決まらなくなる）。
                if (!UserIdentifier.IsValidUserName(userViewModel.Name))
                {
                    ModelState.AddModelError("", Resources.AccountController.Register_InvalidUserName);

                    // **この画面は ViewBag.RoleId を使う。** 詰めずに返すとビューで落ちる。
                    //   dataValueField, dataTextField = "Name"
                    ViewBag.RoleId = new SelectList(RoleManager.Roles, "Name", "Name");

                    // 再表示（入力値は残す）
                    return View(userViewModel);
                }

                user = ApplicationUser.CreateUser(
                    userViewModel.Name, userViewModel.Email, true);

                // ApplicationUserManagerのCreateAsync
                IdentityResult userResult = await UserManager.CreateAsync(
                        user,
                        userViewModel.Password // Passwordはハッシュ化される。
                    );

                if (userResult.Succeeded)
                {
                    // ユーザ登録の成功

                    // ロールの確認
                    if (selectedRoles != null)
                    {
                        // ロールがある
                        
                        // ロールの登録
                        IdentityResult rolesResult = await UserManager.AddToRolesAsync(user.Id, selectedRoles);

                        if (rolesResult.Succeeded)
                        {
                            // ロール登録の成功

                            // リダイレクト（一覧へ）
                            return RedirectToAction("Index", new { Message = EnumAdminMessageId.AddSuccess });
                        }
                        else
                        {
                            // ロール登録の失敗
                            ModelState.AddModelError("", rolesResult.Errors.First());
                        }
                    }
                    else
                    {
                        // ロールがない
                    }
                }
                else
                {
                    // ユーザ登録の失敗
                    ModelState.AddModelError("", userResult.Errors.First());
                }
            }
            else
            {
                // RegisterViewModelの検証に失敗
            }

            // dataValueField, dataTextField = "Name"
            ViewBag.RoleId = new SelectList(RoleManager.Roles, "Name", "Name");

            // 再表示
            return View(userViewModel);
        }

        #endregion

        #region Import

        /// <summary>
        /// 利用者の一括取り込みの画面（初期表示。#640）
        /// GET: /UsersAdmin/Import
        /// </summary>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **ID 連携の上流の利用者を、下流に事前に登録する**（#633 の `create_users=false` の上流は、事前に登録した利用者にだけ結び付く）。
        /// **使えるのは、ほかの管理画面と同じく SystemAdmin だけ**（`Authorize`）。
        /// </remarks>
        [HttpGet]
        public async Task<ActionResult> Import()
        {
            this.Authorize();

            return View(new UsersAdminImportViewModel());
        }

        /// <summary>
        /// 利用者の一括取り込み（#640）
        /// POST: /UsersAdmin/Import
        /// </summary>
        /// <param name="model">UsersAdminImportViewModel</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **行ごとに確かめ、通った行だけを作る**（`UserImport`）。**既に在る利用者（同じ利用者名か同じメアド）は飛ばし、変えない**（人の判断）。
        /// **利用者は、メアドを確認済みにし、パスワードを持たせずに作る**（ID 連携で入る利用者。人の判断）。
        /// **管理のロールは付けない**（人の判断）。**行の数が上限を超えたら、何も作らない**（`Config.UsersImportMaxRows`）。
        /// </remarks>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Import(UsersAdminImportViewModel model)
        {
            this.Authorize();

            if (!ModelState.IsValid)
            {
                return View(model);
            }

            ApplicationUser adminUser = await UserManager.FindByIdAsync(User.Identity.GetUserId());
            int maxRows = Config.UsersImportMaxRows;

            if (!UserImport.TryParse(model.Text, maxRows, out List<UserImportRow> rows))
            {
                Logging.MyOperationTrace(string.Format(
                    "Refused an import of users by {0}({1}), because the list had more than {2} rows.",
                    adminUser?.Id, LogSanitizer.Sanitize(adminUser?.UserName ?? ""), maxRows));

                ModelState.AddModelError("", string.Format(Resources.AdminViews.UsersAdminImportTooManyRows, maxRows));
                return View(model);
            }

            List<string> existingRoles = RoleManager.Roles.Select(x => x.Name).ToList();
            model.Results = new List<UsersAdminImportResult>();

            foreach (UserImportRow row in rows)
            {
                model.Results.Add(await this.ImportRowAsync(row, existingRoles, adminUser));
            }

            return View(model);
        }

        /// <summary>取り込みの 1 行を作る（#640）</summary>
        /// <param name="row">行</param>
        /// <param name="existingRoles">在るロールの名前</param>
        /// <param name="adminUser">取り込んだ管理者</param>
        /// <returns>行の結果</returns>
        private async Task<UsersAdminImportResult> ImportRowAsync(
            UserImportRow row, List<string> existingRoles, ApplicationUser adminUser)
        {
            UserImportOutcome outcome;
            string detail = null;
            UserImportOutcome? refusal = row.Refusal ?? UserImport.CheckRoles(row, existingRoles);

            if (refusal != null)
            {
                outcome = refusal.Value;
            }
            else if (await UserManager.FindByNameAsync(row.UserName) != null
                || await UserManager.FindByEmailAsync(row.Email) != null)
            {
                // **既に在る利用者は、作らず、変えない**（人の判断）
                outcome = UserImportOutcome.AlreadyExists;
            }
            else
            {
                // **メアドは確認済み、パスワードは無し**（人の判断）
                ApplicationUser user = ApplicationUser.CreateUser(row.UserName, row.Email, true);
                IdentityResult created = await UserManager.CreateAsync(user);

                if (!created.Succeeded)
                {
                    outcome = UserImportOutcome.Failed;
                    detail = created.Errors.First();
                }
                else
                {
                    IdentityResult roles = await UserManager.AddToRolesAsync(user.Id, row.Roles.ToArray());

                    if (roles.Succeeded)
                    {
                        outcome = UserImportOutcome.Created;
                    }
                    else
                    {
                        // **ロールを付けられなければ、作った利用者を消す**（ロールの無い利用者を残さない）
                        await UserManager.DeleteAsync(user);
                        outcome = UserImportOutcome.Failed;
                        detail = roles.Errors.First();
                    }
                }
            }

            Logging.MyOperationTrace(string.Format(
                "An import of users by {0}({1}): line {2}, user {3}, {4}.",
                adminUser?.Id, LogSanitizer.Sanitize(adminUser?.UserName ?? ""), row.LineNumber,
                LogSanitizer.Sanitize(row.UserName ?? ""), outcome));

            return new UsersAdminImportResult()
            {
                LineNumber = row.LineNumber,
                UserName = row.UserName,
                Email = row.Email,
                Created = outcome == UserImportOutcome.Created,
                Outcome = UsersAdminController.OutcomeText(outcome, detail)
            };
        }

        /// <summary>行の結果の文面（#640）</summary>
        /// <param name="outcome">結果</param>
        /// <param name="detail">利用者の管理の部品が返した理由</param>
        /// <returns>文面</returns>
        private static string OutcomeText(UserImportOutcome outcome, string detail)
        {
            switch (outcome)
            {
                case UserImportOutcome.Created:
                    return Resources.AdminViews.UsersAdminImportCreated;
                case UserImportOutcome.AlreadyExists:
                    return Resources.AdminViews.UsersAdminImportAlreadyExists;
                case UserImportOutcome.InvalidColumns:
                    return Resources.AdminViews.UsersAdminImportInvalidColumns;
                case UserImportOutcome.InvalidUserName:
                    return Resources.AdminViews.UsersAdminImportInvalidUserName;
                case UserImportOutcome.InvalidEmail:
                    return Resources.AdminViews.UsersAdminImportInvalidEmail;
                case UserImportOutcome.DuplicateInList:
                    return Resources.AdminViews.UsersAdminImportDuplicateInList;
                case UserImportOutcome.AdministrativeRole:
                    return Resources.AdminViews.UsersAdminImportAdministrativeRole;
                case UserImportOutcome.UnknownRole:
                    return Resources.AdminViews.UsersAdminImportUnknownRole;
                default:
                    return string.Format(Resources.AdminViews.UsersAdminImportFailed, detail ?? "");
            }
        }

        #endregion

        #region Update

        /// <summary>
        /// ユーザ編集画面（初期表示）
        /// GET: /UsersAdmin/Edit/1
        /// </summary>
        /// <param name="id">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        public async Task<ActionResult> Edit(string id)
        {
            this.Authorize();

            // 選択したユーザを表示

            // ユーザとロールの情報を取得
            ApplicationUser user = await UserManager.FindByIdAsync(id);
            
            // 「選択可能なロール」に「現在のロール」のチェックを入れる。
            List<ApplicationRole> selectableRoles = this.GetSelectableRoles();
            IList<string> usersRoles = await UserManager.GetRolesAsync(user.Id);

            // ユーザとロールの情報を表示
            return View(new UsersAdminEditViewModel()
            {
                Id = user.Id,

                Name = user.UserName,
                Email = user.Email,

                RolesList = selectableRoles.Select(
                    x => new SelectListItem()
                    {
                        Selected = usersRoles.Contains(x.Name),
                        Text = x.Name,
                        Value = x.Name
                    })
            });
        }

        /// <summary>
        /// ユーザ編集画面（更新処理）
        /// POST: /UsersAdmin/Edit/5
        /// </summary>
        /// <param name="editUser">UsersAdminEditViewModel</param>
        /// <param name="selectedRole">string[]</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Edit(
            [Bind(Include = "Id,Name,Email")] UsersAdminEditViewModel editUser, params string[] selectedRole)
        {
            this.Authorize();

            IdentityResult result = null;

            // 選択したユーザを更新
            if (ModelState.IsValid)
            {
                // UsersAdminEditViewModelの検証に成功

                #region ユーザーの更新

                ApplicationUser user = await UserManager.FindByIdAsync(editUser.Id);                

                // 編集結果を反映
                //   **利用者名とメアドを、それぞれ反映する**（#151 の段階 3）。
                //   以前は「利用者名＝メアド」で、メアドを入れると利用者名も変わっていた。
                //   **ここで return しない。**
                //   この画面は RolesList を持つモデルを要するので、
                //   **下の「再表示」に落として、そこで作らせる**（詰めずに返すとビューで落ちる）。
                bool userNameIsValid = UserIdentifier.IsValidUserName(editUser.Name);

                if (!userNameIsValid)
                {
                    ModelState.AddModelError("", Resources.AccountController.Register_InvalidUserName);
                }
                else
                {
                    user.UserName = editUser.Name;
                    user.Email = editUser.Email;
                }

                // ユーザーの更新
                if (!userNameIsValid || string.IsNullOrWhiteSpace(user.UserName))
                {
                    // 入力値が無い（または利用者名が不正な）ので更新しない。
                }
                else
                {
                    // 入力値で更新する。
                    //  **競合したら、読み直して、変えた項目だけを当て直す**（#331）。**ほかの項目は、読み直した値のまま。**
                    string newUserName = user.UserName;
                    string newEmail = user.Email;
                    result = await UserManager.UpdateWithRetryAsync(user, x =>
                    {
                        x.UserName = newUserName;
                        x.Email = newEmail;
                    });

                    if (result.Succeeded)
                    {
                        #region ロールの更新

                        IList<string> roles = await UserManager.GetRolesAsync(user.Id);

                        //?? : nullだったら右
                        selectedRole = selectedRole ?? new string[] { };

                        // ロールの削除
                        // selectedRoleに含まれないroleNameは削除対象。
                        result = await UserManager.RemoveFromRolesAsync(
                            user.Id, roles.Except(selectedRole).ToArray<string>());

                        if (result.Succeeded)
                        {
                            // ロールの削除の成功

                            // ロールの追加
                            string[] selectedRoles = selectedRole.Except(roles).ToArray<string>();
                            result = await UserManager.AddToRolesAsync(user.Id, selectedRoles);

                            if (result.Succeeded)
                            {
                                // ロールの追加の成功

                                // リダイレクト（一覧へ）
                                return RedirectToAction("Index", new { Message = EnumAdminMessageId.EditSuccess });
                            }
                            else
                            {
                                // ロールの追加の失敗
                                ModelState.AddModelError("", result.Errors.First());
                            }
                        }
                        else
                        {
                            // ロールの削除の失敗
                            ModelState.AddModelError("", result.Errors.First());
                        }

                        #endregion
                    }
                }
                

                // 再表示
                // 「選択可能なロール」に「現在のロール」のチェックを入れる。
                List<ApplicationRole> selectableRoles = this.GetSelectableRoles();
                IList<string> usersRoles = await UserManager.GetRolesAsync(user.Id);

                return View(new UsersAdminEditViewModel()
                {
                    Id = user.Id,

                    Name = user.UserName,
                    Email = user.Email,

                    RolesList = selectableRoles.Select(
                        x => new SelectListItem()
                        {
                            Selected = usersRoles.Contains(x.Name),
                            Text = x.Name,
                            Value = x.Name
                        })
                });

                #endregion
            }
            else
            {
                // UsersAdminEditViewModelの検証に失敗
                //  **同じ画面を、入力した値と項目ごとのエラーを付けて出し直す**（#517）。
                //    **以前はエラーを足してから編集の画面へリダイレクトしていた**ので、エラーが捨てられ、
                //    管理者には、更新されなかったことも、どの項目が悪かったかも分からなかった。
                //    **入力した値（利用者名・メアド）は、ModelState に残った値が欄に出る**（TextBoxFor）。
                //    **ロールのチェックも、送られた選択のまま出す**（GET の画面と違い、現在のロールに戻さない）。
                ApplicationUser target = string.IsNullOrEmpty(editUser.Id) ? null : await UserManager.FindByIdAsync(editUser.Id);

                if (target != null)
                {
                    return View(this.CreateEditViewModel(target, selectedRole ?? new string[] { }));
                }
            }

            // 利用者が引けない（id が無い・消された）なら、一覧へ
            return RedirectToAction("Index");
        }

        /// <summary>検証に失敗した出し直しの、編集画面のモデルを作る（#517）</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="checkedRoles">チェックを入れるロール（送られた選択）</param>
        /// <returns>UsersAdminEditViewModel</returns>
        private UsersAdminEditViewModel CreateEditViewModel(ApplicationUser user, IList<string> checkedRoles)
        {
            List<ApplicationRole> selectableRoles = this.GetSelectableRoles();

            return new UsersAdminEditViewModel()
            {
                Id = user.Id,

                Name = user.UserName,
                Email = user.Email,

                RolesList = selectableRoles.Select(
                    x => new SelectListItem()
                    {
                        Selected = checkedRoles.Contains(x.Name),
                        Text = x.Name,
                        Value = x.Name
                    })
            };
        }

        #endregion

        #region Delete

        /// <summary>
        /// ユーザ削除画面（初期表示）
        /// GET: /UsersAdmin/Delete/5
        /// </summary>
        /// <param name="id"></param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        public async Task<ActionResult> Delete(string id)
        {
            this.Authorize();

            // 選択したユーザを示表
            ApplicationUser user = await UserManager.FindByIdAsync(id);
            
            return View(user);
        }

        /// <summary>
        /// ユーザ削除画面（削除処理）
        /// POST: /UsersAdmin/Delete/5
        /// </summary>
        /// <param name="id">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [ValidateAntiForgeryToken]
        [ActionName("Delete")]
        public async Task<ActionResult> DeleteConfirmed(string id)
        {
            this.Authorize();

            // 選択したユーザを削除

            // ユーザを取得して削除（少々冗長な気がするが）
            ApplicationUser user = await UserManager.FindByIdAsync(id);
            IdentityResult result = await UserManager.DeleteAsync(user);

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

                // 再表示
                return View();
            }
        }

        /// <summary>
        /// 利用者のすべてのセッションを終える（#568）
        /// POST: /UsersAdmin/EndSessions/5
        /// </summary>
        /// <param name="id">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **SecurityStamp を変える**（OWASP ASVS 5.0.0 7.4.5）。確かめ（`SecurityStampValidator`）の間隔のうちに、その利用者のすべてのブラウザのセッションが終わる（#559 のサインアウトと同じ仕組み）。
        /// **以前は、管理者が乗っ取られた利用者のセッションを止める手段が無かった**（パスワードを変えさせるしかなかった）。
        /// **発行済みのトークン（access_token・refresh_token）は止めない**（セッションとは別。失効は `/revoke`）。
        /// </remarks>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> EndSessions(string id)
        {
            this.Authorize();

            ApplicationUser user = string.IsNullOrEmpty(id) ? null : await UserManager.FindByIdAsync(id);

            if (user == null)
            {
                return RedirectToAction("Index", new { Message = EnumAdminMessageId.Error });
            }

            IdentityResult result = await UserManager.UpdateSecurityStampAsync(user.Id);

            if (!result.Succeeded)
            {
                return RedirectToAction("Index", new { Message = EnumAdminMessageId.Error });
            }

            Logging.MyOperationTrace(string.Format(
                "The administrator ended all sessions of {0}({1}).", user.Id,
                LogSanitizer.Sanitize(user.UserName ?? "", Const.LogDetailMaxLength)));

            // **記録も消す**（#579。残しても、SecurityStamp が合わないので断られる）
            UserSessionProvider.DeleteOthersOfUser(user.Id, null);

            return RedirectToAction("Index", new { Message = EnumAdminMessageId.EndSessionsSuccess });
        }

        /// <summary>
        /// 利用者のセッションを 1 つ終える（#579）
        /// POST: /UsersAdmin/EndSession/5
        /// </summary>
        /// <param name="id">string</param>
        /// <param name="handle">記録の手がかり（`UserSessionProvider.HandleOf`）</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **その端末のセッションの記録を消す**（OWASP ASVS 5.0.0 7.4.5）。**SecurityStamp は変えない**ので、ほかの端末のセッションと refresh_token は残る（すべてを終えるのは `EndSessions`）。
        /// **手がかりは、その利用者の記録の中だけで引く**（ほかの利用者の記録は終えない）。
        /// </remarks>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> EndSession(string id, string handle)
        {
            this.Authorize();

            ApplicationUser user = string.IsNullOrEmpty(id) ? null : await UserManager.FindByIdAsync(id);

            if (user == null || !UserSessionProvider.EndOfUser(user.Id, handle))
            {
                return RedirectToAction("Index", new { Message = EnumAdminMessageId.Error });
            }

            Logging.MyOperationTrace(string.Format(
                "The administrator ended a session of {0}({1}).", user.Id,
                LogSanitizer.Sanitize(user.UserName ?? "", Const.LogDetailMaxLength)));

            return RedirectToAction("Index", new { Message = EnumAdminMessageId.EndSessionSuccess });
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