//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：AccountController
//* クラス日本語名  ：AccountのController（テンプレート）の サインアップ・パスワード
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/25  玄人 幸道         新規（AccountController.cs から partial に分割。#294）
//*  2026/10/28  玄人 幸道         確認待ちの利用者を作り直さない、パスワードの失念で存在を明かさない、
//*                                利用者が居ないときはエラー画面、リセットの code を確かめてから表示（#294）
//*  2026/12/31  玄人 幸道         ID 連携の上流で管理するドメイン（email_domains）のメアドで、サインアップ・パスワードの失念・リセットをさせない（#641）
//**********************************************************************************

/*
サインアップ（利用者の登録・メアド検証）と、
パスワードの失念・リセットを担うAccountControllerの一部
*/

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.ViewModels;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.IdP;

using System.Threading.Tasks;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

using Touryo.Infrastructure.Public.Str;

namespace MultiPurposeAuthSite.Controllers
{
    // **AccountController の サインアップ・パスワード**（partial。本体は AccountController.cs）
    public partial class AccountController
    {
        #region サインアップ プロセス

        #region サインアップ

        /// <summary>
        /// サインアップ画面（初期表示）
        /// GET: /Account/Register
        /// </summary>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        [AllowAnonymous]
        public async Task<ActionResult> Register()
        {
            if (Config.EnableSignupProcess)
            {
                // データの生成
                await this.CreateData();

                // サインアップ画面（初期表示）
                return View(new AccountRegisterViewModel());
            }
            else
            {
                // エラー画面
                return View("Error");
            }
        }

        /// <summary>
        /// サインアップ画面でサインアップ
        /// POST: /Account/Register
        /// </summary>
        /// <param name="model">RegisterViewModel</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Register(AccountRegisterViewModel model)
        {
            if (Config.EnableSignupProcess)
            {
                // AccountRegisterViewModelの検証
                if (ModelState.IsValid)
                {
                    // AccountRegisterViewModelの検証に成功

                    // **利用者名とメアドの両方を受け取る**（#151）。
                    string userName = model.Name;
                    string email = model.Email;

                    // **ID 連携の上流で管理するドメインのメアドでは、作らない**（#641。`email_domains`）。
                    //   **ドメインで決める**ので、利用者が居るかどうかは、この断りから分からない。
                    if (!AccountLink.MayManageAccountWithoutIdFederation(email))
                    {
                        Logging.MyOperationTrace(
                            "Rejected a sign-up, because the domain of the e-mail address signs in only by an ID federation. (email_domains)");

                        ModelState.AddModelError("", Resources.AccountViews.SignupOnlyByIdFederation);
                    }
                    // **利用者名に `@` を禁じる**（サインインの入力がどちらなのか決まらなくなるため）。
                    else if (!UserIdentifier.IsValidUserName(userName))
                    {
                        ModelState.AddModelError("", Resources.AccountController.Register_InvalidUserName);
                    }
                    else if (!string.IsNullOrWhiteSpace(email))
                    {
                        // 利用者名もメアドも在る場合。

                        #region サインアップ済み（メアドの確認待ち）

                        //  **メアドの確認待ちの利用者が既に在れば、作り直さない**（#294）。
                        //    以前は、消して、送られてきたパスワードで作り直していた。
                        //    **それでは、確認待ちの利用者を他人が登録し直して、パスワードを差し替えられる**
                        //    （確認のメールは本人に届くので、本人が踏むと、差し替えたパスワードのまま確認済みになる）。
                        //    **また、作成の失敗の理由を見ずに消していたので、作り直しも失敗すると、利用者が消えるだけだった。**
                        //
                        //  **既存の利用者に、確認のメールを送り直すだけにする**（画面は成功のときと同じ）。
                        //    **パスワードは変わらない。** 忘れていれば、パスワードの失念から戻せる（確認前でもリセットできる）。
                        //    **確認済み・外部ログイン済みの利用者は、下の作成が重複で失敗する**（従来どおり）。
                        ApplicationUser oldUser = await UserManager.FindByEmailAsync(email);

                        if (oldUser != null
                            && !oldUser.EmailConfirmed
                            && oldUser.Logins.Count == 0)
                        {
                            // メアド検証用のメールを送信して、
                            await this.SendConfirmEmail(oldUser);

                            // VerifyEmailAddress画面へ遷移
                            return View("VerifyEmailAddress");
                        }

                        #endregion

                        #region サインアップ

                        // ユーザを作成
                        ApplicationUser user = ApplicationUser.CreateUser(userName, email, false);

                        // ApplicationUserManagerのCreateAsync
                        IdentityResult result = await UserManager.CreateAsync(
                                user,
                                model.Password // Passwordはハッシュ化される。
                            );

                        // 結果の確認
                        if (result.Succeeded)
                        {
                            // オペレーション・トレース・ログ出力
                            Logging.MyOperationTrace(string.Format("{0}({1}) has signed up.", user.Id, user.UserName));

                            // ロールに追加。
                            await this.UserManager.AddToRoleAsync(user, Const.Role_User);
                            await this.UserManager.AddToRoleAsync(user, Const.Role_Admin);

                            // **メアドは常に在るので、必ず検証する**（#151）。
                            //   **約款は、メアド検証のリンクを踏んだ後に出る**（下の Agreement）。

                            // サインインの前にメアド検証用のメールを送信して、
                            await this.SendConfirmEmail(user);

                            // VerifyEmailAddress画面へ遷移
                            return View("VerifyEmailAddress");
                        }
                        else
                        {
                            // 作成(CreateAsync)に失敗（メアド・利用者名の重複、パスワードの規則など）
                            this.AddErrors(result);
                        }

                        #endregion
                    }
                    else
                    {
                        // メアドが空の場合（[Required] なので、通常は来ない）。
                        // todo: 必要に応じて、エラーメッセージの表示を検討してください。
                    }
                }
                else
                {
                    // AccountRegisterViewModelの検証に失敗
                }

                // 再表示
                return View(model);
            }
            else
            {
                // エラー画面
                return View("Error");
            }
        }

        #endregion

        // → 「サインアップ」から遷移

        #region メアド検証

        /// <summary>
        /// メアド検証画面（メールからのリンクで結果表示）
        /// GET: /Account/EmailConfirmation
        /// </summary>
        /// <param name="userId">string</param>
        /// <param name="code">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        [AllowAnonymous]
        public async Task<ActionResult> EmailConfirmation(string userId, string code)
        {
            // 入力の検証
            if (string.IsNullOrWhiteSpace(userId)
                || string.IsNullOrWhiteSpace(code))
            {
                // エラー画面
                return View("Error");
            }
            else
            {
                ApplicationUser user = await UserManager.FindByIdAsync(userId);

                if (Config.DisplayAgreementScreen)
                {
                    //　約款あり
                    if (user == null)
                    {
                        // 削除済み
                        // todo: 必要に応じて、エラーメッセージの表示を検討してください。
                    }
                    else if (user.EmailConfirmed)
                    {
                        // 確認済み
                        // todo: 必要に応じて、エラーメッセージの表示を検討してください。
                    }
                    else
                    {
                        // 約款画面を表示
                        return View(
                            "Agreement",
                             new AccountAgreementViewModel
                             {
                                 UserId = userId,
                                 Code = code,
                                 Agreement = GetContentOfLetter.Get("Agreement", CustomEncode.UTF_8, null),
                                 AcceptedAgreement = false
                             });
                    }

                    // エラー画面
                    return View("Error");
                }
                else
                {
                    //　約款なし

                    if (user == null)
                    {
                        // 削除済み・誤った userId（#294。500 にしない）
                        return View("Error");
                    }

                    // アクティベーション
                    IdentityResult result = await UserManager.ConfirmEmailAsync(user, code);

                    // メアド検証結果 ( "EmailConfirmation" or "Error"
                    if (result.Succeeded)
                    {
                        // オペレーション・トレース・ログ出力
                        Logging.MyOperationTrace(string.Format("{0}({1}) has confirmed.", user.Id, user.UserName));

                        return View("EmailConfirmation");
                    }
                    else
                    {
                        // エラー画面
                        return View("Error");
                    }
                }
            }
        }

        /// <summary>
        /// メアド検証画面（約款）
        /// POST: /Account/EmailConfirmation
        /// </summary>
        /// <param name="model">AccountAgreementViewModel</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> EmailConfirmation(AccountAgreementViewModel model)
        {
            if (Config.DisplayAgreementScreen)
            {
                // AccountAgreementViewModelの検証
                if (ModelState.IsValid)
                {
                    // AccountAgreementViewModelの検証に成功

                    // **メアドのアクティベーションを必ず伴う**（#151）。
                    if (model.AcceptedAgreement)
                    {
                        // 同意された。
                        ApplicationUser user = await UserManager.FindByIdAsync(model.UserId);

                        if (user == null)
                        {
                            // 削除済み・誤った userId（#294。500 にしない）
                            return View("Error");
                        }

                        // アクティベーション
                        IdentityResult result = await UserManager.ConfirmEmailAsync(user, model.Code);

                        // メアド検証結果 ( "EmailConfirmation" or "Error"
                        if (result.Succeeded)
                        {
                            // メールの送信
                            this.SendRegisterCompletedEmail(user);

                            // オペレーション・トレース・ログ出力
                            Logging.MyOperationTrace(string.Format("{0}({1}) has been activated.", user.Id, user.UserName));

                            // 完了画面
                            return View("EmailConfirmation");
                        }
                        else
                        {
                            // 失敗
                            this.AddErrors(result);
                        }
                    }
                    else
                    {
                        // 同意されていない。
                        // todo: 必要に応じて、エラーメッセージの表示を検討してください。
                    }
                }
                else
                {
                    // AccountAgreementViewModelの検証に失敗
                }

                // 再表示
                return View("Agreement", model);
            }
            else
            {
                // エラー画面
                return View("Error");
            }
        }

        #endregion

        #endregion

        #region パスワードの失念・変更プロセス

        #region パスワードの失念

        /// <summary>
        /// ForgotPassword画面（初期表示）
        /// GET: /Account/ForgotPassword
        /// </summary>
        /// <returns>ActionResult</returns>
        [HttpGet]
        [AllowAnonymous]
        public ActionResult ForgotPassword()
        {
            // ForgotPassword画面（初期表示）
            return View();
        }

        /// <summary>
        /// ForgotPassword画面（メールの送信）
        /// POST: /Account/ForgotPassword
        /// </summary>
        /// <param name="model">ForgotPasswordViewModel</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> ForgotPassword(AccountForgotPasswordViewModel model)
        {
            // AccountForgotPasswordViewModelの検証
            if (ModelState.IsValid)
            {
                // AccountForgotPasswordViewModelの検証に成功

                // ユーザの取得（サインインできないので、User.Identity.GetUserId()は使用不可能）
                ApplicationUser user = await UserManager.FindByEmailAsync(model.Email);

                // **ID 連携の上流で管理する利用者には、リセットのメールを送らない**（#641。`email_domains`）。
                //   **画面は、送ったときと同じ**（#294。居るかどうかを明かさない）。
                if (user != null && !AccountLink.MayManageAccountWithoutIdFederation(user.Email))
                {
                    Logging.MyOperationTrace(string.Format(
                        "Did not send a password reset to {0}({1}), because the domain of the e-mail address signs in only by an ID federation. (email_domains)",
                        user.Id, user.UserName));

                    user = null;
                }

                // 補足 : EmailConfirmedされて無くても、PasswordResetを可能にした。
                // 理由 : EmailConfirmed前にForgotPasswordすると、復帰する方法がなくなるので。
                if (user != null)
                {
                    // ユーザが取得できた場合。

                    // パスワード リセット用のメールを送信
                    await this.SendConfirmEmailForPasswordReset(user);
                }

                // "パスワードの失念の確認"画面を表示
                //   **居ても居なくても、同じ画面を返す**（#294）。
                //   Security的な意味で、ユーザーが存在しないことを（UI経由で）公開しない
                //   （以前は、居なければ入力画面を出し直していたので、画面の違いで分かった）。
                return View("ForgotPasswordConfirmation");
            }
            else
            {
                // AccountForgotPasswordViewModelの検証に失敗
            }

            // 再表示
            return View(model);
        }

        #endregion

        // → 「パスワードの失念」から遷移

        #region パスワード・リセット

        /// <summary>
        /// パスワード・リセット画面（メールからのリンクで初期表示）
        /// GET: /Account/ResetPassword
        /// </summary>
        /// <param name="userId">string</param>
        /// <param name="code">string</param>
        /// <returns>ActionResult</returns>
        [HttpGet]
        [AllowAnonymous]
        public async Task<ActionResult> ResetPassword(string userId, string code)
        {
            if (string.IsNullOrWhiteSpace(userId)
                || string.IsNullOrWhiteSpace(code))
            {
                // パラメタが無い場合はエラー
                return View("Error");
            }
            else
            {
                ApplicationUser user = await UserManager.FindByIdAsync(userId);

                //  **code を確かめてから、利用者の情報（メアド）を画面に出す**（#294）。
                //    以前は確かめなかったので、userId が分かれば、code が何でもメアドが出た。
                //    **利用者が居ない・code が合わないときは、どちらもエラー画面**（500 にしない）。
                if (user == null
                    || !await UserManager.VerifyUserTokenAsync(
                        user, UserManager.Options.Tokens.PasswordResetTokenProvider,
                        UserManager<ApplicationUser>.ResetPasswordTokenPurpose, code))
                {
                    return View("Error");
                }

                // **ID 連携の上流で管理する利用者には、パスワードを決めさせない**（#641。設定を足す前に送ったリンクも）。
                if (!AccountLink.MayManageAccountWithoutIdFederation(user.Email))
                {
                    ModelState.AddModelError("", Resources.AccountViews.ResetPasswordOnlyByIdFederation);
                }

                // User情報をResetPassword画面に表示することも可能。

                return View(new AccountResetPasswordViewModel
                {
                    UserId = user.Id,
                    Email = user.Email,
                    Code = code
                });
            }
        }

        /// <summary>
        /// パスワード・リセット画面でリセット
        /// POST: /Account/ResetPassword
        /// </summary>
        /// <param name="model">ResetPasswordViewModel</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> ResetPassword(AccountResetPasswordViewModel model)
        {
            // AccountResetPasswordViewModelの検証
            if (ModelState.IsValid)
            {
                // AccountResetPasswordViewModelの検証に成功

                // パスワードのリセット
                ApplicationUser user = await UserManager.FindByIdAsync(model.UserId);

                if (user == null)
                {
                    // 削除済み・誤った userId（#294。500 にしない）
                    return View("Error");
                }

                // **ID 連携の上流で管理する利用者には、パスワードを決めさせない**（#641。`email_domains`）。
                //   **code を確かめてから断る**（code を持たない要求に、その利用者がドメインの対象かを返さない。code が合わなければ、下のリセットが今のまま断る）。
                if (!AccountLink.MayManageAccountWithoutIdFederation(user.Email)
                    && await UserManager.VerifyUserTokenAsync(
                        user, UserManager.Options.Tokens.PasswordResetTokenProvider,
                        UserManager<ApplicationUser>.ResetPasswordTokenPurpose, model.Code))
                {
                    Logging.MyOperationTrace(string.Format(
                        "Rejected a password reset of {0}({1}), because the domain of the e-mail address signs in only by an ID federation. (email_domains)",
                        user.Id, user.UserName));

                    ModelState.AddModelError("", Resources.AccountViews.ResetPasswordOnlyByIdFederation);
                    return View(model);
                }

                IdentityResult result = await UserManager.ResetPasswordAsync(user, model.Code, model.Password);

                // 結果の確認
                if (result.Succeeded)
                {
                    // パスワードのリセットの成功

                    // メールの送信
                    this.SendPasswordResetCompletedEmail(user);

                    // オペレーション・トレース・ログ出力
                    Logging.MyOperationTrace(string.Format("{0}({1}) has reset own password.", user.Id, user.UserName));

                    // "パスワードのリセットの確認"画面を表示 
                    return View("ResetPasswordConfirmation");
                }
                else
                {
                    // パスワードのリセットの失敗

                    // 結果のエラー情報を追加
                    this.AddErrors(result);
                }
            }
            else
            {
                // ResetPasswordViewModelの検証に失敗
            }

            // 再表示
            return View(model);
        }

        #endregion

        #endregion
    }
}
