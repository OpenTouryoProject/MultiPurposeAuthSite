//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：AccountController
//* クラス日本語名  ：AccountのController（テンプレート）の 外部ログイン
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/25  玄人 幸道         新規（AccountController.cs から partial に分割。#294）
//*  2026/10/26  玄人 幸道         name / email のクレームが無いとき、例外で落ちないようにした（#294）
//*  2026/10/27  玄人 幸道         外部ログインの失敗の出口ごとに、理由を OPERATION に記録する（#294）
//*  2026/10/29  玄人 幸道         外部ログインの結果を見る、クレームの入れ替え、name を必須にしない、知らない provider を断る（#294）
//*  2026/10/30  玄人 幸道         クレームの入れ替えを、同じ発行元の分だけにした（#294）
//*  2026/12/10  玄人 幸道         ID 連携・外部ログインで、256 文字を超えるメアドと、画面の上限（64 文字）に収まらない利用者名を、理由の画面で断るようにした（#516）
//*  2026/12/10  玄人 幸道         ID 連携・外部ログインで、外部ログインの行に入らない長さの連携の鍵（sub・NameID・外部ログインの鍵）を、理由の画面で断るようにした（#518）
//*  2026/12/15  玄人 幸道         ID 連携・外部ログインでも、2FA を有効にした利用者には 2FA を求め、メアドで自動に結び付けないようにした（#562）
//*  2026/12/30  玄人 幸道         EnableSignupProcess=false のときは、外部ログインで新しい利用者を作らないようにした（#628）
//*  2026/12/31  玄人 幸道         ID 連携だけでサインインさせるドメインの利用者を、外部ログインでサインインさせない・作らないようにした（#639）
//*  2026/12/31  玄人 幸道         メアドが未確認の既存の利用者には、メアドで自動に結び付けないようにした（#642）
//**********************************************************************************

/*
外部ログインを用いた外部認証の開始処理とコールバック処理（連携・新規登録・ログイン）を担うAccountControllerの一部
*/

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Entity;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.IdP;
using Sts = MultiPurposeAuthSite.Extensions.Sts;

using System.Linq;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Security.Claims;

using System.Web.Mvc;

using Microsoft.Owin.Security;
using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite.Controllers
{
    // **AccountController の 外部ログイン**（partial。本体は AccountController.cs）
    public partial class AccountController
    {
        #region 送信と受信

        /// <summary>
        /// 外部Login（Redirect）の開始
        /// POST: /Account/ExternalLogin
        /// </summary>
        /// <param name="provider">string</param>
        /// <param name="returnUrl">string</param>
        /// <returns>ActionResult</returns>
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public ActionResult ExternalLogin(string provider, string returnUrl)
        {
            //  **登録されていない provider は、サインイン画面へ戻す**（#294。net10.0 版は Challenge が例外になっていた）。
            if (!AuthenticationManager.GetExternalAuthenticationTypes().Any(x => x.AuthenticationType == provider))
            {
                Logging.MyOperationTrace(string.Format(
                    "An unknown external login provider was requested. ({0})", LogSanitizer.Sanitize(provider)));

                return RedirectToAction("Login");
            }

            // Request a redirect to the external login provider
            // 外部ログイン プロバイダーへのリダイレクトを要求します
            return new ExternalLoginStarter(
                provider,
                Url.Action("ExternalLoginCallback", "Account", new { ReturnUrl = returnUrl }));
        }

        /// <summary>
        /// 外部LoginのCallback（ExternalLoginCallback）
        /// Redirect後、外部Login providerに着信し、そこで、
        /// URL fragmentを切捨てCookieに認証Claim情報を設定、
        /// その後、ココにRedirectされ、認証Claim情報を使用してSign-Inする。
        /// （外部Login providerからRedirectで戻る先のURLのAction method）
        /// GET: /Account/ExternalLoginCallback
        /// </summary>
        /// <param name="returnUrl">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        [AllowAnonymous]
        public async Task<ActionResult> ExternalLoginCallback(string returnUrl)
        {
            // ManageControllerはサインイン後なので、uidが一致する必要がある。
            // AccountControllerはサインイン前なので、uidの一致は不要だが、
            // サインアップかどうかを判定して処理する必要がある。

            // asp.net mvc - MVC 5 Owin Facebook Auth results in Null Reference Exception - Stack Overflow
            // http://stackoverflow.com/questions/19564479/mvc-5-owin-facebook-auth-results-in-null-reference-exception

            // ログイン プロバイダーが公開している認証済みユーザーに関する情報を受け取る。
            AuthenticateResult authenticateResult = await AuthenticationManager.AuthenticateAsync(DefaultAuthenticationTypes.ExternalCookie);
            // 外部ログイン・プロバイダからユーザに関する情報を取得する。
            ExternalLoginInfo externalLoginInfo = await AuthenticationManager.GetExternalLoginInfoAsync();

            IdentityResult result = null;
            SignInStatus signInStatus = SignInStatus.Failure;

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

                // **プロバイダ固有のクレームは、ここではなく Startup で標準の型にそろえる**（#140 / #249）。
                //   net10.0 : ClaimActions、net48 : Provider の OnAuthenticated。
                //   ここに足すと、両アプリに同じ処理を二重に持つことになる。

                if (idClaim != null)
                {
                    // UserLoginInfoの生成
                    UserLoginInfo login = new UserLoginInfo(idClaim.Issuer, idClaim.Value);

                    // クレーム情報（ID情報とe-mail, name情報）を抽出
                    //   **name / email は返さないプロバイダがある**ので、null のまま進める。
                    //   **email は鍵なので必須、name は無くてよい**（#294。利用者名はメアドから作れる）。
                    string id = idClaim.Value;
                    string name = nameClaim?.Value;
                    string email = emailClaim?.Value;

                    // **上流が「検証済み」と言っているか**（#140）。
                    //   **既定のプロバイダ構成では、このクレームは来ない。**
                    //   その場合は「言っていない」として扱う（無い ＝ false）。
                    string emailVerified =
                        identity.FindFirst(OAuth2AndOIDCConst.email_verified)?.Value;

                    // **鍵はメアド**（#151）。
                    //   **メアドは常に在って一意**なので、鍵はメアドで決まる。
                    string uid = email;

                    // **新規に作るときの利用者名**（#151）。
                    //   上流の識別子がそのまま使えるならそれを、
                    //   **`@` を含んで使えないならメアドから作る**（利用者名に `@` は禁じている）。
                    //   **長さは、画面と同じ上限にそろえる**（#516）。収まる名前が無ければ null で、作るところで断る。
                    string newUserName = UserIdentifier.NewUserNameFromExternal(name, email);

                    // **利用者の行に入らない長さのメアドは、受けない**（#516）。
                    //   画面は入力の検証で断る（#515）が、ここは画面を通らない。DB のストアでは書くところで失敗していた。
                    if (!UserIdentifier.IsWithinMaxLengthOfEmail(email))
                    {
                        Logging.MyOperationTrace(string.Format(
                            "Rejected an external sign-in because the e-mail address is too long ({0} characters).", email.Length));

                        ViewBag.Reason = Resources.AccountViews.ExternalLoginValueTooLong;
                        return View("ExternalLoginFailure");
                    }

                    // **外部ログインの行に入らない長さの連携の鍵は、受けない**（#518。仕様に従わない上流だけ）。
                    if (!UserIdentifier.IsWithinMaxLengthOfProviderKey(externalLoginInfo.Login.ProviderKey))
                    {
                        Logging.MyOperationTrace(string.Format(
                            "Rejected an external sign-in because the federation key is too long ({0} characters).", externalLoginInfo.Login.ProviderKey.Length));

                        ViewBag.Reason = Resources.AccountViews.ExternalLoginValueTooLong;
                        return View("ExternalLoginFailure");
                    }

                    // **ID 連携だけでサインインさせるドメインのメアドは、外部ログイン（ソーシャル）で受けない**（#639）。
                    //   **作る・メアドで結び付く経路は、外部サービスが返したメアドで見る。** 結び付いた利用者は、下で利用者の行のメアドでも見る。
                    ActionResult refusedByDomain = this.RefuseExternalSignInOnlyByIdFederation(email, null);

                    if (refusedByDomain != null)
                    {
                        return refusedByDomain;
                    }

                    if (!string.IsNullOrWhiteSpace(email))
                    {
                        // クレーム情報（e-mail情報）を取得できた（name は無くてよい。#294）。

                        // 既存の外部ログインを確認する。
                        ApplicationUser user = await UserManager.FindAsync(login);

                        if (user != null)
                        {
                            // **結び付いた利用者の行のメアドでも見る**（#639）。
                            ActionResult refusedLinkedByDomain = this.RefuseExternalSignInOnlyByIdFederation(user.Email, user);

                            if (refusedLinkedByDomain != null)
                            {
                                return refusedLinkedByDomain;
                            }

                            // 既存の外部ログインがある場合。

                            // ユーザーが既に外部ログインしている場合は、クレームをRemove, Addで更新し、
                            // **同じ種類の古いクレームを消してから足す**（#294）。
                            result = await this.ReplaceClaimAsync(user, emailClaim);
                            result = await this.ReplaceClaimAsync(user, nameClaim);

                            // SignInAsyncより、ExternalSignInAsyncが適切。
                            // 既存の外部ログイン・プロバイダでサインイン
                            signInStatus = await SignInManager.ExternalSignInAsync(
                                                 loginInfo: externalLoginInfo,
                                                 isPersistent: false); // 外部ログインの Cookie 永続化は常に false.

                            //  **2FA を有効にした利用者は、MPAS の 2FA も通す**（#562。上流のサインインだけでは入れない）。
                            if (signInStatus == SignInStatus.RequiresVerification)
                            {
                                return this.RedirectToTwoFactorAfterExternalSignIn(externalLoginInfo.Login.LoginProvider, user, returnUrl);
                            }

                            //  **サインインできていなければ、先へ進めない**（#294。LockedOut など。RequiresVerification は、上で 2FA の画面へ送った）。
                            if (signInStatus != SignInStatus.Success)
                            {
                                return this.ExternalSignInFailed(externalLoginInfo.Login.LoginProvider, user, signInStatus);
                            }

                            // セッションの初期化
                            this.InitSessionAfterlogin();

                            // オペレーション・トレース・ログ出力
                            Logging.MyOperationTrace(string.Format("{0}({1}) has signed in with a verified external account.", user.Id, user.UserName));

                            return RedirectToLocal(returnUrl);
                        }
                        else
                        {
                            // 既存の外部ログインがない。

                            // AccountControllerで、ユーザーが既に外部ログインしていない場合は、
                            // 外部ログインだけで済むか、サインアップからかを確認する必要がある。

                            // サインアップ済みの可能性を探る
                            // **メアドで引く**（#151。鍵がメアドになった）。
                            user = await UserManager.FindByEmailAsync(uid);

                            if (user != null)
                            {
                                // サインアップ済み → 外部ログイン追加だけで済む

                                AccountLinkCheck linkCheck = AccountLink.CheckLinkToExistingUser(emailVerified, user.EmailConfirmed);

                                // **結び付ける先の利用者のメアドが未確認なら、結び付けない**（#642）。
                                //   **未確認の利用者は、メアドの持ち主が作ったとは限らない**（サインアップは、確認の前にパスワードを決めさせる）。
                                if (linkCheck == AccountLinkCheck.NeedsConfirmedLocalEmail)
                                {
                                    Logging.MyOperationTrace(string.Format(
                                        "Rejected linking an external login to {0}({1}) "
                                        + "because the email address of the existing user is not confirmed.",
                                        user.Id, user.UserName));

                                    ViewBag.Reason = Resources.AccountViews.ExternalLoginNeedsConfirmedLocalEmail;

                                    return View("ExternalLoginFailure");
                                }

                                // **メアドを鍵にして既存アカウントに結ぶなら、検証済みでなければならない**（#140）。
                                if (linkCheck == AccountLinkCheck.NeedsVerifiedEmail)
                                {
                                    // **結び付けない。** 画面に理由を出し、明示的な追加へ誘導する。
                                    Logging.MyOperationTrace(string.Format(
                                        "Rejected linking an external login to {0}({1}) "
                                        + "because the upstream did not assert email_verified.",
                                        user.Id, user.UserName));

                                    ViewBag.Reason = Resources.AccountViews.ExternalLoginNeedsVerifiedEmail;

                                    return View("ExternalLoginFailure");
                                }

                                // **2FA を有効にした利用者には、自動で結び付けない**（#562。2FA を通る前に、上流の利用者の行を残さない）。
                                if (await this.RefusesAutoLinkForTwoFactorAsync(user, externalLoginInfo.Login.LoginProvider))
                                {
                                    return View("ExternalLoginFailure");
                                }

                                // 外部ログイン（ = UserLoginInfo ）の追加
                                // **メアドで引いているので、メアドの一致は自明**（#151）。
                                result = await UserManager.AddLoginAsync(user.Id, externalLoginInfo.Login);

                                // クレーム（emailClaim, nameClaim, etc.）の追加
                                if (result.Succeeded)
                                {
                                    result = await UserManager.AddClaimAsync(user.Id, emailClaim);
                                    result = await this.ReplaceClaimAsync(user, nameClaim); // name は無いことがある
                                    // 保存するクレームを足すなら、ここ
                                    // ・・・
                                    // ・・・
                                    // ・・・
                                }

                                // 上記の結果の確認
                                if (result.Succeeded)
                                {
                                    // SignInAsync、ExternalSignInAsync
                                    // 通常のサインイン（外部ログイン「追加」時はSignInAsyncを使用する）
                                    await SignInManager.SignInAsync(
                                        user,
                                        isPersistent: false,    // rememberMe は false 固定（外部ログインの場合）
                                        rememberBrowser: false); // **2FA を通っていないので、2FA の印（ブラウザ記憶）を出さない**（#562）

                                    // セッションの初期化
                                    this.InitSessionAfterlogin();

                                    // オペレーション・トレース・ログ出力
                                    Logging.MyOperationTrace(string.Format("{0}({1}) has signed in with a verified external account.", user.Id, user.UserName));

                                    // リダイレクト
                                    return RedirectToLocal(returnUrl);
                                }
                                else
                                {
                                    // 外部ログインの追加に失敗した場合
                                    this.LogExternalLoginUserFailed(externalLoginInfo, "link to existing user", result);

                                    // 結果のエラー情報を追加
                                    this.AddErrors(result);
                                }
                            }
                            else
                            {
                                // サインアップ済みでない → サインアップから行なう。
                                // If the user does not have an account, then prompt the user to create an account
                                // ユーザがアカウントを持っていない場合、アカウントを作成するようにユーザに促します。
                                ViewBag.ReturnUrl = returnUrl;
                                ViewBag.LoginProvider = login.LoginProvider;

                                // **サインアップを止めた配備（`EnableSignupProcess=false`）では、外部ログインで新しい利用者を作らない**（#628）。
                                //   以前は設定を見ずに作っていた。**既存の利用者へのサインイン（上）は、今のまま通す。**
                                if (!AccountLink.MayCreateUserOnExternalSignIn())
                                {
                                    Logging.MyOperationTrace("Rejected creating a user by an external sign-in because the sign-up process is disabled.");

                                    ViewBag.Reason = Resources.AccountViews.ExternalLoginSignupDisabled;
                                    return View("ExternalLoginFailure");
                                }

                                // 外部ログイン プロバイダのユーザー情報でユーザを作成
                                // **利用者名とメアドを別に渡す**（#151）。
                                // **画面の上限に収まる利用者名が無ければ、作らない**（#516）。
                                if (newUserName == null)
                                {
                                    Logging.MyOperationTrace("Rejected creating a user by an external sign-in because the user name is too long.");

                                    ViewBag.Reason = Resources.AccountViews.ExternalLoginValueTooLong;
                                    return View("ExternalLoginFailure");
                                }

                                user = ApplicationUser.CreateUser(newUserName, email, true);

                                // **上流が検証していないメアドを「確認済み」として定着させない**（#140）。
                                user.EmailConfirmed = AccountLink.EmailConfirmedForNewUser(emailVerified);

                                // ユーザの新規作成（パスワードは不要）
                                result = await UserManager.CreateAsync(user);

                                // 結果の確認
                                if (result.Succeeded)
                                {
                                    // ユーザの新規作成が成功した場合

                                    // ロールに追加。
                                    await this.UserManager.AddToRoleAsync(user.Id, Const.Role_User);
                                    await this.UserManager.AddToRoleAsync(user.Id, Const.Role_Admin);

                                    // 外部ログイン（ = idClaim）の追加
                                    result = await UserManager.AddLoginAsync(user.Id, externalLoginInfo.Login);

                                    // クレーム（emailClaim, nameClaim, etc.）の追加
                                    if (result.Succeeded)
                                    {
                                        result = await UserManager.AddClaimAsync(user.Id, emailClaim);
                                        result = await this.ReplaceClaimAsync(user, nameClaim); // name は無いことがある
                                        // 保存するクレームを足すなら、ここ
                                        // ・・・
                                        // ・・・
                                        // ・・・
                                    }

                                    // 結果の確認
                                    if (result.Succeeded)
                                    {
                                        // 外部ログインの追加に成功した場合 → サインイン

                                        // SignInAsync、ExternalSignInAsync
                                        // 通常のサインイン（外部ログイン「追加」時はSignInAsyncを使用する）
                                        await SignInManager.SignInAsync(
                                           user: user,
                                           isPersistent: false,    // rememberMe は false 固定（外部ログインの場合）
                                           rememberBrowser: false); // **2FA を通っていないので、2FA の印（ブラウザ記憶）を出さない**（#562）

                                        // セッションの初期化
                                        this.InitSessionAfterlogin();

                                        // オペレーション・トレース・ログ出力
                                        Logging.MyOperationTrace(string.Format("{0}({1}) has signed up with a verified external account.", user.Id, user.UserName));

                                        // リダイレクト
                                        return RedirectToLocal(returnUrl);
                                    }
                                    else
                                    {
                                        // 外部ログインの追加に失敗した場合
                                        this.LogExternalLoginUserFailed(externalLoginInfo, "link to new user", result);

                                        // 結果のエラー情報を追加
                                        this.AddErrors(result);
                                    }
                                }
                                else
                                {
                                    // ユーザの新規作成が失敗した場合
                                    this.LogExternalLoginUserFailed(externalLoginInfo, "create user", result);

                                    // 結果のエラー情報を追加
                                    this.AddErrors(result);
                                } // else処理済
                            } // else処理済
                        } // else処理済
                    }
                    else
                    {
                        // クレーム情報（e-mail情報）を取得できなかった。
                        this.LogExternalLoginClaimsMissing(externalLoginInfo, true, false);
                    }
                }
                else
                {
                    // クレーム情報（ID情報）を取得できなかった。
                    this.LogExternalLoginClaimsMissing(externalLoginInfo, false, false);
                }
            }
            else
            {
                // ログイン情報を取得できなかった。
                // **失敗の出口ごとに、理由を記録する**（#294）。
                //   **以前は、どの出口も画面を返すだけで、何が起きたのか残らなかった。**
                // **外部ログインの Cookie（.AspNet.ExternalCookie）が届いていたか**も残す。
                //   届いていなければ、プロバイダからの戻りで Cookie が送られなかった（SameSite など）。
                //   届いていて読めなければ、Cookie の中身（machineKey など）を疑う。
                bool hasExternalCookie = Request.Cookies.AllKeys.Any(
                    x => x != null && x.EndsWith(DefaultAuthenticationTypes.ExternalCookie));

                Logging.MyOperationTrace(string.Format(
                    Resources.Diagnostics.LogExternalLoginInfoMissing,
                    hasExternalCookie ? "present" : "absent"));
            }

            // ログイン情報を受け取れなかった場合や、その他の問題が在った場合。
            return View("ExternalLoginFailure");
        }

        #endregion

        #region 問題の記録

        /// <summary>必要なクレームが揃わなかったことを記録する（#294）</summary>
        /// <param name="externalLoginInfo">ExternalLoginInfo</param>
        /// <param name="noEmail">email が無い</param>
        /// <param name="noName">name が無い</param>
        /// <remarks>
        /// **無かったクレームの種類だけを書く。** 値は個人情報なので書かない。
        /// noEmail と noName が両方 false なら、ID情報（NameIdentifier）が無かったことを表す。
        /// </remarks>
        private void LogExternalLoginClaimsMissing(
            ExternalLoginInfo externalLoginInfo, bool noEmail, bool noName)
        {
            List<string> missing = new List<string>();

            if (!noEmail && !noName) missing.Add(nameof(ClaimTypes.NameIdentifier));
            if (noEmail) missing.Add(nameof(ClaimTypes.Email));
            if (noName) missing.Add(nameof(ClaimTypes.Name));

            Logging.MyOperationTrace(string.Format(
                Resources.Diagnostics.LogExternalLoginClaimsMissing,
                externalLoginInfo.Login.LoginProvider, string.Join(",", missing)));
        }

        /// <summary>利用者を作れなかった・結べなかったことを記録する（#294）</summary>
        /// <param name="externalLoginInfo">ExternalLoginInfo</param>
        /// <param name="step">どの段階で失敗したか</param>
        /// <param name="result">IdentityResult</param>
        /// <remarks>
        /// **エラーの件数だけを書く。**
        /// ASP.NET Identity 2 の IdentityResult には Code が無く、
        /// Errors（説明文）には利用者名やメアドが入るので書かない。
        /// どの段階で失敗したかが分かれば、DB と突き合わせて調べられる。
        /// </remarks>
        private void LogExternalLoginUserFailed(
            ExternalLoginInfo externalLoginInfo, string step, IdentityResult result)
        {
            Logging.MyOperationTrace(string.Format(
                Resources.Diagnostics.LogExternalLoginUserFailed,
                externalLoginInfo.Login.LoginProvider, step,
                result.Errors.Count() + " error(s)"));
        }

        #endregion

        #region 外部ログイン・ID 連携で共用する補助（#294）

        /// <summary>同じ種類のクレームを、新しい値に入れ替える</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="claim">新しいクレーム（null なら何もしない）</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>
        /// **以前は「新しい値を消して、新しい値を足す」だった**（`RemoveClaimAsync(user.Id, 新しいクレーム)`）。
        /// **値が変わると古いクレームが消えずに残り、たまっていった。**
        /// **同じ種類の古いクレームを全部消してから足す。**
        /// </remarks>
        private async Task<IdentityResult> ReplaceClaimAsync(ApplicationUser user, Claim claim)
        {
            if (claim == null)
            {
                return IdentityResult.Success;
            }

            //  **消すのは同じ発行元（プロバイダ）の分だけ**（#294）。種類だけで消すと、ほかのプロバイダのクレームまで消えた。
            foreach (Claim old in (await UserManager.GetClaimsAsync(user.Id))
                .Where(c => c.Type == claim.Type && c.Issuer == claim.Issuer).ToList())
            {
                await UserManager.RemoveClaimAsync(user.Id, old);
            }

            return await UserManager.AddClaimAsync(user.Id, claim);
        }

        /// <summary>既存の結び付けで、サインインできなかったときの応答</summary>
        /// <param name="loginProvider">外部ログイン・上流の名前</param>
        /// <param name="user">ApplicationUser</param>
        /// <param name="signInStatus">SignInStatus</param>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **以前は結果を見ずに、セッションを初期化し「has signed in」を記録して先へ進んでいた**
        /// （実際にはサインインしていないので、権限は渡らない）。
        /// **ロックアウトならロックアウトの画面、それ以外は失敗の画面を返す。**
        /// </remarks>
        private ActionResult ExternalSignInFailed(string loginProvider, ApplicationUser user, SignInStatus signInStatus)
        {
            Logging.MyOperationTrace(string.Format(
                Resources.Diagnostics.LogExternalLoginSignInFailed,
                loginProvider, user.Id, signInStatus.ToString()));

            return (signInStatus == SignInStatus.LockedOut) ? View("Lockout") : View("ExternalLoginFailure");
        }

        /// <summary>
        /// 2FA を有効にした利用者に、外部ログイン・ID 連携を、メアドで自動に結び付けない（#562）。
        /// </summary>
        /// <param name="user">メアドで引いた既存の利用者</param>
        /// <param name="loginProvider">外部ログインの提供者（ID 連携なら上流の Issuer）</param>
        /// <returns>結び付けないなら true（`ViewBag.Reason` に理由を入れる）</returns>
        /// <remarks>
        /// **結び付けると、2FA を通る前に、上流の利用者の外部ログインの行が残る**（後で 2FA を無効にすると、その行で入れる）。
        /// **本人は、パスワードと 2FA でサインインし、[ログインの管理] から足す**（人の判断。OWASP ASVS 5.0.0 6.3.4）。
        /// </remarks>
        private async Task<bool> RefusesAutoLinkForTwoFactorAsync(ApplicationUser user, string loginProvider)
        {
            if (!await UserManager.GetTwoFactorEnabledAsync(user.Id))
            {
                return false;
            }

            Logging.MyOperationTrace(string.Format(
                "Rejected linking a login of {0} to {1}({2}) automatically because the user uses two-factor authentication.",
                loginProvider, user.Id, user.UserName));

            ViewBag.Reason = Resources.AccountViews.ExternalLoginNeedsLocalSignInForTwoFactor;
            return true;
        }

        /// <summary>
        /// 外部ログイン・ID 連携のサインインで 2FA を求められたら、2FA の画面へ送る（#562）。
        /// </summary>
        /// <param name="loginProvider">外部ログインの提供者（ID 連携なら上流の Issuer）</param>
        /// <param name="user">利用者</param>
        /// <param name="returnUrl">2FA の後に戻る先</param>
        /// <returns>2FA の手段の選択（SendCode）へのリダイレクト</returns>
        /// <remarks>
        /// **上流のサインインだけでは入れない**（人の判断。上流の `amr`・`acr` では省かない）。
        /// **2FA の画面の後は、`returnUrl` へ戻る**（`VerifyCode` の `RedirectToLocal`）。
        /// </remarks>
        private ActionResult RedirectToTwoFactorAfterExternalSignIn(string loginProvider, ApplicationUser user, string returnUrl)
        {
            Logging.MyOperationTrace(string.Format(
                "{0}({1}) signed in with {2} and needs two-factor authentication.", user.Id, user.UserName, loginProvider));

            return this.RedirectToAction("SendCode", new { ReturnUrl = returnUrl, RememberMe = false });
        }

        #endregion

        /// <summary>ID 連携だけでサインインさせるドメインのメアドなら、外部ログイン（ソーシャル）を断る（#639）</summary>
        /// <param name="email">メアド（外部サービスが返した値か、結び付いた利用者の行の値）</param>
        /// <param name="user">結び付いた利用者（まだ分からなければ null。ログに出すだけ）</param>
        /// <returns>断るなら理由の画面、受けるなら null</returns>
        /// <remarks>
        /// **外部ログインは、ID 連携の上流ではない**（`AccountLink.MaySignInWithoutIdFederation`）。
        /// **ドメインがどの上流の `email_domains` にも入らなければ、何もしない**（以前と同じ）。
        /// </remarks>
        private ActionResult RefuseExternalSignInOnlyByIdFederation(string email, ApplicationUser user)
        {
            if (AccountLink.MaySignInWithoutIdFederation(email))
            {
                return null;
            }

            Logging.MyOperationTrace(string.Format(
                "Rejected an external sign-in {0}because the domain of the e-mail address signs in only by an ID federation. (email_domains)",
                user == null ? "" : string.Format("of {0}({1}) ", user.Id, user.UserName)));

            ViewBag.Reason = Resources.AccountViews.SignInOnlyByIdFederation;
            return View("ExternalLoginFailure");
        }
    }
}
