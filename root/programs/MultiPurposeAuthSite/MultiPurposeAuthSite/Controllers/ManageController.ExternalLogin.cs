//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：ManageController
//* クラス日本語名  ：ManageのController の外部ログイン・同意
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/29  玄人 幸道         新規（ManageController.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         外部ログインの結び付けでブラウザ記憶(2FA)を付けない・
//*                                AccountController に揃えた（name が無い・メアドで照合・クレームの入れ替え・
//*                                他人の結び付け・未登録の provider）、最後のサインインの手段を消させない（#294）
//*  2026/10/30  玄人 幸道         外部ログインの解除でパスワードを確かめる・結び付けを始めた利用者と照合する・
//*                                外部ログインの Cookie を捨てる（#294）
//*  2026/12/10  玄人 幸道         外部ログインを足すとき、外部ログインの行に入らない長さの連携の鍵を断るようにした（#518）
//*  2026/12/31  玄人 幸道         ID 連携の上流で管理する利用者（email_domains）に、ExternalLogin・ExternalLoginCallback を断るようにした（#641）
//**********************************************************************************

/*
外部ログインの関連付け・解除、
同意の一覧・取り消しを担うManageControllerの一部
*/

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Entity;
using MultiPurposeAuthSite.ViewModels;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.IdP;
using MultiPurposeAuthSite.Util.Sts;
using Sts = MultiPurposeAuthSite.Extensions.Sts;

using System;
using System.Linq;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;

using System.Web.Mvc;

using Microsoft.Owin.Security;
using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;

using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite.Controllers
{
    // **ManageController の外部ログイン・同意**（partial。本体は ManageController.cs）
    public partial class ManageController
    {
        #region (External) Logins

        /// <summary>
        /// 同意（consent grant）の一覧（#272 の段階 2 / D-6）
        /// GET: /Manage/ConsentGrants
        /// </summary>
        /// <param name="message">ManageMessageId</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **利用者が「どのアプリケーションに何を許したか」を見る画面である。
        /// **記録するなら、取り消せなければならない**（そうでないと記録が増えるだけになる）。
        /// </remarks>
        [HttpGet]
        public async Task<ActionResult> ConsentGrants(EnumManageMessageId? message)
        {
            ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());

            ViewBag.StatusMessage = (message == EnumManageMessageId.RevokeConsentSuccess)
                ? Resources.ManageController.RevokeConsentSuccess : "";

            List<ConsentGrantViewModel> grants = new List<ConsentGrantViewModel>();

            foreach (KeyValuePair<string, string> kv
                in Sts.ConsentProvider.GetByUser(user.Id))
            {
                // **client_name を引けなければ client_id を出す**
                //   （登録を消した後でも、同意の記録は残る）。
                string clientName = Helper.GetInstance().GetClientName(kv.Key);

                grants.Add(new ConsentGrantViewModel()
                {
                    ClientId = kv.Key,
                    ClientName = string.IsNullOrEmpty(clientName) ? kv.Key : clientName,
                    Scopes = kv.Value
                });
            }

            return View(new ManageConsentGrantsViewModel() { Grants = grants });
        }

        /// <summary>
        /// 同意を取り消す（#272 の段階 2 / D-6）
        /// POST: /Manage/RevokeConsent
        /// </summary>
        /// <param name="clientId">client_id</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **次の認可で同意画面が出る**（`prompt=none` なら `consent_required`）。
        /// **発行済みのトークンは失効しない。** そちらは `/revoke`（RFC 7009）の役目である。
        /// </remarks>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> RevokeConsent(string clientId)
        {
            ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());

            Sts.ConsentProvider.Revoke(user.Id, clientId);

            return RedirectToAction("ConsentGrants",
                new { Message = EnumManageMessageId.RevokeConsentSuccess });
        }

        /// <summary>
        /// 外部ログイン管理画面（初期表示）
        /// GET: /Manage/ManageLogins
        /// </summary>
        /// <param name="message">ManageMessageId</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        public async Task<ActionResult> ManageLogins(EnumManageMessageId? message)
        {
            if (Config.CanEditExtLogin
                && Config.EnableEditingOfUserAttribute)
            {
                // 色々な結果メッセージの設定
                ViewBag.StatusMessage =
                    message == EnumManageMessageId.Error ? Resources.ManageController.Error
                    : message == EnumManageMessageId.RemovePhoneSuccess ? Resources.ManageController.RemovePhoneSuccess
                    : message == EnumManageMessageId.AccountConflictInSocialLogin ? Resources.ManageController.AccountConflictInSocialLogin
                    : message == EnumManageMessageId.PasswordIncorrect ? Resources.ManageController.PasswordIncorrect
                    : message == EnumManageMessageId.PasswordNotSet ? Resources.ManageController.PasswordNotSet
                    : "";

                // 認証されたユーザを取得
                ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());

                // **解除にはパスワードが要る**（#294）。持っていれば、入力欄を出す。
                ViewBag.HasPassword = await UserManager.HasPasswordAsync(user.Id);

                // 現在の認証ユーザが外部ログイン済みの外部ログイン情報を取得
                IList<UserLoginInfo> userLogins = await UserManager.GetLoginsAsync(User.Identity.GetUserId());

                // 現在の認証ユーザが未ログインの外部ログイン情報を取得
                List<AuthenticationDescription> otherLogins = new List<AuthenticationDescription>();

                #region Collect otherLogins
                //// auth : AuthenticationDescription
                //// ul   : UserLoginInfo
                //otherLogins = AuthenticationManager.GetExternalAuthenticationTypes().
                //    Where(auth => userLogins.All(ul => auth.AuthenticationType != ul.LoginProvider)).ToList();

                // 以下と等価（どっちが楽？）

                IEnumerable<AuthenticationDescription> allExternalLogins = AuthenticationManager.GetExternalAuthenticationTypes();
                foreach (AuthenticationDescription auth in allExternalLogins)
                {
                    bool flg = true;
                    foreach (UserLoginInfo ul in userLogins)
                    {
                        if (auth.AuthenticationType == ul.LoginProvider)
                        {
                            flg = false;
                        }
                    }

                    // userLoginsに存在しないものだけ追加
                    if (flg) otherLogins.Add(auth);
                }
                #endregion

                // 削除ボタンを表示するかしないか。
                // 通常ログインがあるか、外部ログイン・カウントが１以上ある場合に表示する。
                ViewBag.ShowRemoveButton = user.PasswordHash != null || userLogins.Count > 1;

                // 表示
                return View(new ManageLoginsViewModel
                {
                    CurrentLogins = userLogins,
                    OtherLogins = otherLogins
                });
            }
            else
            {
                // エラー画面
                return View("Error");
            }
        }

        /// <summary>
        /// 外部ログイン削除
        /// POST: /Manage/RemoveLogin
        /// </summary>
        /// <param name="loginProvider">loginProvider</param>
        /// <param name="providerKey">providerKey</param>
        /// <param name="password">今のパスワード（#294）</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> RemoveLogin(string loginProvider, string providerKey, string password)
        {
            if (Config.CanEditExtLogin && Config.EnableEditingOfUserAttribute)
            {
                // メッセージ列挙型
                EnumManageMessageId? message;

                ApplicationUser user = await UserManager.FindByIdAsync(User.Identity.GetUserId());

                IdentityResult result = null;

                // **最後のサインインの手段は消させない**（#294）。
                //   **パスワードが無く、外部ログインが 1 つだけなら断る。**
                //   **以前は画面で削除ボタンを隠すだけ**（`ShowRemoveButton`）で、要求を送れば消せた。
                if (!await UserManager.HasPasswordAsync(user.Id)
                    && (await UserManager.GetLoginsAsync(user.Id)).Count <= 1)
                {
                    Logging.MyOperationTrace(string.Format(
                        "{0}({1}) tried to remove the last way to sign in.", user.Id, user.UserName));

                    return RedirectToAction("ManageLogins", new { Message = EnumManageMessageId.Error });
                }

                // **パスワードを確かめる**（#294。以前はセッションだけで外せた）。
                EnumManageMessageId? error = await this.VerifyPasswordAsync(user, password);
                if (error != null)
                {
                    return RedirectToAction("ManageLogins", new { Message = error });
                }

                // ログインを削除
                result = await UserManager.RemoveLoginAsync(
                    User.Identity.GetUserId(), new UserLoginInfo(loginProvider, providerKey));

                // 結果の確認
                if (result.Succeeded)
                {
                    // ログイン削除の成功

                    // クレームを削除（**ログインを消せてから**。#294）
                    // Memory Provider使用の時
                    // 「コレクションが変更されました。列挙操作は実行されない可能性があります。」
                    // 問題で若干冗長なコードに。
                    List<Claim> lc = new List<Claim>();
                    foreach (Claim c in user.Claims)
                    {
                        if (c.Issuer == loginProvider)
                        {
                            lc.Add(c);
                        }
                    }
                    foreach (Claim c in lc)
                    {
                        await UserManager.RemoveClaimAsync(user.Id, c);
                    }

                    // 再ログイン
                    if (await this.ReSignInAsync())
                    {
                        // 再ログインに成功
                        message = EnumManageMessageId.RemoveExternalLoginSuccess;
                    }
                    else
                    {
                        // 再ログインに失敗
                        message = EnumManageMessageId.Error;
                    }
                }
                else
                {
                    // ログイン削除の失敗
                    message = EnumManageMessageId.Error;
                }

                // ログイン管理画面（ログイン削除結果
                return RedirectToAction("ManageLogins", new { Message = message });
            }
            else
            {
                // エラー画面
                return View("Error");
            }
        }

        /// <summary>
        /// 外部ログイン（リダイレクト）の開始
        /// POST: /Manage/ExternalLogin
        /// </summary>
        /// <param name="provider">string</param>
        /// <returns>ActionResult</returns>
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> ExternalLogin(string provider)
        {
            // **ID 連携の上流で管理する利用者には、させない**（#641。`email_domains`）。
            ActionResult refused = await this.RefuseIfOnlyByIdFederationAsync(nameof(ExternalLogin));
            if (refused != null)
            {
                return refused;
            }

            if (Config.CanEditExtLogin
                && Config.EnableEditingOfUserAttribute)
            {
                // **登録されていない provider は、外部ログインの管理画面へ戻す**（#294。AccountController と同じ）。
                if (!AuthenticationManager.GetExternalAuthenticationTypes().Any(x => x.AuthenticationType == provider))
                {
                    Logging.MyOperationTrace(string.Format(
                        "An unknown external login provider was requested. ({0})", LogSanitizer.Sanitize(provider)));

                    return RedirectToAction("ManageLogins", new { Message = EnumManageMessageId.Error });
                }

                // Request a redirect to the external login provider
                //  to link a login for the current user.
                // 現在のユーザーのログインをリンクするために
                // 外部ログイン プロバイダーへのリダイレクトを要求します。
                return new ExternalLoginStarter(
                provider,
                Url.Action("ExternalLoginCallback", "Manage"), User.Identity.GetUserId());
            }
            else
            {
                // エラー画面
                return View("Error");
            }
        }

        /// <summary>
        /// 外部LoginのCallback（ExternalLoginCallback）
        /// Redirect後、外部Login providerに着信し、そこで、
        /// URL fragmentを切捨てCookieに認証Claim情報を設定、
        /// その後、ココにRedirectされ、認証Claim情報を使用してSign-Inする。
        /// （外部Login providerからRedirectで戻る先のURLのAction method）
        /// GET: /Manage/ExternalLoginCallback
        /// </summary>
        /// <param name="returnUrl">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        public async Task<ActionResult> ExternalLoginCallback(string returnUrl)
        {
            // **ID 連携の上流で管理する利用者には、させない**（#641。`email_domains`）。
            ActionResult refused = await this.RefuseIfOnlyByIdFederationAsync(nameof(ExternalLoginCallback));
            if (refused != null)
            {
                return refused;
            }

            if (Config.CanEditExtLogin
                && Config.EnableEditingOfUserAttribute)
            {
                // AccountControllerはサインアップかどうかを判定して処理する必要がある。
                // ManageControllerは判定不要だが、サインイン後なので、uidが一致する必要がある。

                // asp.net mvc - MVC 5 Owin Facebook Auth results in Null Reference Exception - Stack Overflow
                // http://stackoverflow.com/questions/19564479/mvc-5-owin-facebook-auth-results-in-null-reference-exception

                // ログイン プロバイダーが公開している認証済みユーザーに関する情報を受け取る。
                AuthenticateResult authenticateResult = await AuthenticationManager.AuthenticateAsync(DefaultAuthenticationTypes.ExternalCookie);
                // 外部ログイン・プロバイダからユーザに関する情報を取得する。
                //   **始めた利用者の id と照合する**（#294。`ExternalLoginStarter` が入れた値）。
                //   **以前は入れるだけで照合しておらず**、ほかの経路・ほかの利用者が始めた外部ログインも受けていた。
                ExternalLoginInfo externalLoginInfo = await AuthenticationManager.GetExternalLoginInfoAsync(
                    Config.SaltParameter, User.Identity.GetUserId());

                // **外部ログインの Cookie は、ここで捨てる**（#294。読んだ後は要らない）。
                AuthenticationManager.SignOut(DefaultAuthenticationTypes.ExternalCookie);

                IdentityResult result = null;
                //SignInStatus signInStatus = SignInStatus.Failure;

                if (authenticateResult != null
                    && authenticateResult.Identity != null
                    && externalLoginInfo != null)
                {
                    // ログイン情報を受け取れた場合、クレーム情報を分析
                    ClaimsIdentity identity = authenticateResult.Identity;

                    // ID情報とe-mail, name情報は必須
                    Claim idClaim = identity.FindFirst(ClaimTypes.NameIdentifier);
                    Claim emailClaim = identity.FindFirst(ClaimTypes.Email);
                    Claim nameClaim = identity.FindFirst(ClaimTypes.Name);

                    // 外部ログインで取得するクレームを標準化する。
                    // ・・・
                    // ・・・
                    // ・・・

                    if (idClaim != null)
                    {
                        // UserLoginInfoの生成
                        UserLoginInfo login = new UserLoginInfo(idClaim.Issuer, idClaim.Value);

                        // **外部ログインの行に入らない長さの連携の鍵は、受けない**（#518。仕様に従わない上流だけ。AccountController と同じ）。
                        if (!UserIdentifier.IsWithinMaxLengthOfProviderKey(login.ProviderKey))
                        {
                            Logging.MyOperationTrace(string.Format(
                                "Rejected adding an external login because the federation key is too long ({0} characters).", login.ProviderKey.Length));

                            return RedirectToAction("ManageLogins", new { Message = EnumManageMessageId.Error });
                        }

                        // クレーム情報（ID情報とe-mail, name情報）を抽出
                        //   **name / email は返さないプロバイダがある**ので、null のまま進める。
                        //   **email は鍵なので必須、name は無くてよい**（#294。AccountController と同じ）。
                        string id = idClaim.Value;
                        string name = nameClaim?.Value;
                        string email = "";

                        #region nameClaim対策 (今の所無し)
                        //・・・
                        #endregion

                        #region emailClaim対策 (Facebook & Twitter)

                        // **Facebook / Twitter は取り下げた**（#249。`StartupAuth` で登録していない）。
                        //   **削除せずコメントアウトにしてある**（戻せるように）。
                        //   同じ処理が `AccountController.ExternalLoginCallback` にもある。
                        //if (emailClaim == null)
                        //{
                        //    // emailClaimが取得できなかった場合、
                        //    if (externalLoginInfo.Login.LoginProvider == "Facebook")
                        //    {
                        //        ClaimsIdentity excIdentity = AuthenticationManager.GetExternalIdentity(DefaultAuthenticationTypes.ExternalCookie);
                        //        string access_token = excIdentity.FindFirstValue("FacebookAccessToken");
                        //        FacebookClient facebookClient = new FacebookClient(access_token);

                        //        // e.g. :
                        //        // "/me?fields=id,email,gender,link,locale,name,timezone,updated_time,verified,last_name,first_name,middle_name"
                        //        dynamic myInfo = facebookClient.Get("/me?fields=email,name,last_name,first_name,middle_name,gender");

                        //        email = myInfo.email; // Microsoft.Owin.Security.Facebookでは、emailClaimとして取得できない。
                        //        emailClaim = new Claim(ClaimTypes.Email, email); // emailClaimとして生成
                        //    }
                        //    else if (externalLoginInfo.Login.LoginProvider == "Twitter")
                        //    {
                        //        string access_token = externalLoginInfo.ExternalIdentity.Claims.Where(
                        //            x => x.Type == "urn:twitter:access_token").Select(x => x.Value).FirstOrDefault();
                        //        string access_secret = externalLoginInfo.ExternalIdentity.Claims.Where(
                        //            x => x.Type == "urn:twitter:access_secret").Select(x => x.Value).FirstOrDefault();

                        //        JObject myInfo = await WebAPIHelper.GetInstance().GetTwitterAccountInfo(
                        //            "include_email=true",
                        //            access_token, access_secret,
                        //            Config.TwitterAuthenticationClientId,
                        //            Config.TwitterAuthenticationClientSecret);

                        //        email = (string)myInfo[OAuth2AndOIDCConst.Scope_Email]; // Microsoft.Owin.Security.Twitterでは、emailClaimとして取得できない。
                        //        emailClaim = new Claim(ClaimTypes.Email, email); // emailClaimとして生成
                        //    }
                        //}
                        //else
                        if (emailClaim != null)
                        {
                            // emailClaimが取得できた場合、
                            email = emailClaim.Value;
                        }
                        #endregion

                        // **鍵はメアド**（#151 の段階 3）。
                        string uid = email;

                        if (!string.IsNullOrWhiteSpace(email))
                        {
                            // クレーム情報（e-mail情報）を取得できた（name は無くてよい。#294）。

                            // サインイン中のユーザ
                            ApplicationUser currentUser = await UserManager.FindByIdAsync(User.Identity.GetUserId());

                            // 既存の外部ログインを確認する。
                            ApplicationUser user = await UserManager.FindAsync(login);

                            if (user != null)
                            {
                                // 既存の外部ログインがある場合。

                                if (user.Id != currentUser.Id)
                                {
                                    // **ほかの利用者に結び付いている**（#294）。
                                    //   **以前は、その利用者のクレームを書き換え、成功したように戻っていた。**
                                    return RedirectToAction("ManageLogins",
                                        new { Message = EnumManageMessageId.AccountConflictInSocialLogin });
                                }

                                // ユーザーが既に外部ログインしている場合は、クレームを更新する。
                                //   **同じ種類の古いクレームを消してから足す**（#294）。
                                result = await this.ReplaceClaimAsync(user, emailClaim);
                                result = await this.ReplaceClaimAsync(user, nameClaim);

                                // ManageControllerではサインイン済みなので、何もしない。
                                return RedirectToAction("ManageLogins");
                            }
                            else
                            {
                                // 既存の外部ログインがない。

                                // ManageControllerではサインアップ・サインイン
                                // 済みなので、外部ログインの追加のみ行なう。
                                user = currentUser;

                                // uid（e-mail情報）が一致している必要がある。
                                //   **利用者名ではなく、メアドと比べる**（#294）。
                                //   **利用者名とメアドを分けた**（#151）**後も利用者名と比べていた**ので、
                                //   **利用者名がメアドと違う利用者は、外部ログインを結び付けられなかった。**
                                if (string.Equals(user.Email, uid, StringComparison.OrdinalIgnoreCase))
                                {
                                    // uid（e-mail情報）が一致している。

                                    // 外部ログイン（ = UserLoginInfo ）の追加
                                    result = await UserManager.AddLoginAsync(user.Id, externalLoginInfo.Login);

                                    // クレーム（emailClaim, nameClaim, etc.）の追加
                                    if (result.Succeeded)
                                    {
                                        result = await this.ReplaceClaimAsync(user, emailClaim);
                                        result = await this.ReplaceClaimAsync(user, nameClaim); // name は無いことがある
                                        // ・・・
                                        // ・・・
                                        // ・・・
                                    }

                                    // 上記の結果の確認
                                    if (result.Succeeded)
                                    {
                                        // 外部ログインの追加に成功した場合 → サインイン

                                        // SignInAsync、ExternalSignInAsync
                                        // 通常のサインイン（外部ログイン「追加」時はSignInAsyncを使用する）
                                        //   **ここでブラウザ記憶(2FA)を付けない**（#294。ReSignInAsync と同じ理由）。
                                        //   **以前は true 固定で、外部ログインを結び付けただけで、
                                        //   そのブラウザでは以後 2FA が要求されなくなっていた。**
                                        await SignInManager.SignInAsync(
                                            user,
                                            isPersistent: false,     // rememberMe は false 固定（外部ログインの場合）
                                            rememberBrowser: false); // ブラウザ記憶(2FA)

                                        // **外部ログインで認証した**ので、auth_time を書く。
                                        this.WriteAuthTime();

                                        // リダイレクト
                                        return RedirectToAction("ManageLogins");
                                    }
                                    else
                                    {
                                        // 外部ログインの追加に失敗した場合

                                        // 結果のエラー情報を追加
                                        this.AddErrors(result);
                                    }
                                }
                                else
                                {
                                    // uid（e-mail情報）が一致していない。
                                    // 外部ログインのアカウントを間違えている。
                                    return RedirectToAction("ManageLogins", 
                                        new { Message = EnumManageMessageId.AccountConflictInSocialLogin });

                                } // else処理済
                            } // else処理済
                        } // クレーム情報（e-mail情報）を取得できなかった。
                    } // クレーム情報（ID情報）を取得できなかった。
                } // ログイン情報を取得できなかった。

                // ログイン情報を受け取れなかった場合や、その他の問題が在った場合。
                return RedirectToAction("ManageLogins", new { Message = EnumManageMessageId.Error });
            }
            else
            {
                // エラー画面
                return View("Error");
            }
        }

        #endregion
    }
}
