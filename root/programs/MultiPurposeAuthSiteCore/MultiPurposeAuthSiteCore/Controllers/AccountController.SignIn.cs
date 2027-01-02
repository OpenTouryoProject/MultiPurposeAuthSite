//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：AccountController
//* クラス日本語名  ：AccountのController（テンプレート）の サインイン・サインアウト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/25  玄人 幸道         新規（AccountController.cs から partial に分割。#294）
//*  2026/10/28  玄人 幸道         LogOff を Logout に改名した（Login と対にする。#294）
//*  2026/10/28  玄人 幸道         未確認メアドの確認メールはパスワードが合ったときだけ送る、WebAuthn のロックアウト判定を直した（#294）
//*  2026/10/28  玄人 幸道         ReturnUrl と login_hint の取り出し方を net48 版に揃えた（#294）
//*  2026/10/28  玄人 幸道         auth_time の Cookie を、改ざんできない形で書く（#294）
//*  2026/10/29  玄人 幸道         ID 連携に ReturnUrl を渡す（#294）
//*  2026/11/01  玄人 幸道         Extensions/Sts へ移したエンドポイントの部品（CmnLogoutEndpoint）を呼ぶ（#321）
//*  2026/11/02  玄人 幸道         WebAuthn の種データを、その利用者のサインインの時だけ作るようにした（#325）
//*  2026/11/06  玄人 幸道         Open棟梁 の OAuth2AndOIDCConst に在る名前は、そちらを使うようにした（OpenTouryo#663。#337）
//*  2026/12/03  玄人 幸道         POST の /end_session でサインインが見えなければ、同じサイトから送り直させる（認証 Cookie が付かない。#455）
//*  2026/12/11  玄人 幸道         利用者名・メアドの無い通常のサインインを、引かずにエラーにした（#525）
//*  2026/12/15  玄人 幸道         サインアウト（Logout・EndSession）で SecurityStamp を変え、写した認証 Cookie もサーバの側で断るようにした（#559）
//*  2026/12/15  玄人 幸道         サインインの後のセッションの初期化（InitSessionAfterlogin）に、auth_time にする認証の時刻を渡せるようにした（ID 連携では上流の認証時刻。#563）
//*  2026/12/15  玄人 幸道         WebAuthn のサインインの userVerification を、要求の値ではなく required に固定した（OWASP ASVS 5.0.0 6.3.4。#561）
//*  2026/12/18  玄人 幸道         E2E 専用の、古い形のパスワードのテスト利用者のフックを足した（#575）
//*  2026/12/18  玄人 幸道         サインアウト（/Account/Logout）を、偽造防止のトークン付きの POST だけで受け、GET は確認の画面にした（ASVS 5.0.0 3.5.3。#568）
//*  2026/12/19  玄人 幸道         パスキーのサインインは、ロックアウトの間も通すようにした（ロックアウトの悪用への備え。#569）
//*  2026/12/19  玄人 幸道         パスキーのサインインに、チケットの印（TwoFactorRequirement.SignedInWithKey）を付けるようにした（2FA を求める利用者の多要素の扱い。#569）
//*  2026/12/21  玄人 幸道         サインアウトで SecurityStamp を変えず、その端末のセッションだけを終えるようにした（#579）
//*  2026/12/29  玄人 幸道         .NET のコード分析のセキュリティの規則の警告を、理由を書いて抑えた（#602）
//*  2026/12/31  玄人 幸道         ID 連携だけでサインインさせるドメインの利用者を、パスワード・パスキーのサインインで断るようにした（#639）
//*  2027/01/02  玄人 幸道         OP のセッションの値を、暗号論的な乱数の 160 ビット（RandomToken）で作る（#647）
//*  2027/01/02  玄人 幸道         サインインの失敗（居ない利用者・パスワードの誤り・ロックアウト・未確認のメアド・パスキーの assertion の誤り）を操作ログに残す（OWASP ASVS 5.0.0 16.3.1。#654）
//**********************************************************************************

/*
サインイン（ID・パスワード、WebAuthn、ID 連携の開始）とサインアウト、
RP-Initiated Logout（end_session_endpoint）を担うAccountControllerの一部
*/

using MultiPurposeAuthSite.Co;
using Sts = MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.ViewModels;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.IdP;
using MultiPurposeAuthSite.Extensions.Sts;
using FIDO = MultiPurposeAuthSite.Extensions.FIDO;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Stj = System.Text.Json;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using AspNetId = Microsoft.AspNetCore.Identity;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Fido2NetLib;

using Touryo.Infrastructure.Framework.StdMigration;
using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;
using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite.Controllers
{
    // **AccountController の サインイン・サインアウト**（partial。本体は AccountController.cs）
    public partial class AccountController
    {
        /// <summary>InitSessionAfterlogin</summary>
        /// <param name="authTimeUtc">認証した時刻（UTC。無ければ今。ID 連携では上流の認証時刻。#563）</param>
        private void InitSessionAfterlogin(DateTime? authTimeUtc = null)
        {
            // AppScan指摘の反映
            this.FxSessionAbandon();
            // SessionIDの切換にはこのコードが必要である模様。
            // https://support.microsoft.com/ja-jp/help/899918/how-and-why-session-ids-are-reused-in-asp-net
            Response.Cookies.Set(this.SessionCookieName, "", this._cookieOptions);
            Response.Cookies.Set(Config.AuthTimeCookieName,
                AuthTimeCookie.ProtectAuthTime(authTimeUtc ?? DateTime.UtcNow), this._cookieOptions);

            // **OP のセッションの識別子を作る**（#310）。
            //   **ここがセッションの始まり**である（`sid` はこの値から引く）。
            this.SetOpSessionCookie(MultiPurposeAuthSite.Util.Sts.RandomToken.Create()); // 暗号論的な乱数の 160 ビット（#647。以前は UUID 1 つ）
        }

        #region サインイン

        /// <summary>
        /// サインイン画面（初期表示）
        /// GET: /Account/Login
        /// </summary>
        /// <param name="returnUrl">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpGet]
        [AllowAnonymous]
        public async Task<ActionResult> Login(string returnUrl)
        {
            // データの生成
            await this.CreateData();

            // Clear the existing external cookie to ensure a clean login process
            await HttpContext.SignOutAsync(IdentityConstants.ExternalScheme);

            string loginHint = "";

            if (!string.IsNullOrEmpty(returnUrl))
            {
                // RawUrlから、UrlデコードしたReturnUrlを取得
                returnUrl = CustomEncode.UrlDecode(
                    UriOperator.GetParameterFromQueryString("ReturnUrl", Request.GetEncodedUrl()));

                // ReturnUrlからLoginHintを取得
                //   **ReturnUrl の中の値は、もう 1 段エンコードされている**ので戻す。
                loginHint = CustomEncode.UrlDecode(
                    UriOperator.GetParameterFromQueryString("login_hint", returnUrl));
            }

            // ReturnUrl
            //   **外部ログインの部分ビュー（_ExternalLoginsListPartial）が戻り先として使う。**
            ViewBag.ReturnUrl = returnUrl;

            // サインイン画面（初期表示）
            string sequenceNo = "";

            // **WebAuthn の往復の手順**（#137）。
            //   **challenge はここでは作らない。** 利用者名が決まってから
            //   **`GetAssertionOptions` が作る**（手順 1）。
            if (Config.FIDOServerMode == FIDO.EnumFidoType.WebAuthn)
            {
                sequenceNo = "0";
            }

            // **Email 欄が「利用者名またはメアド」の入力である**（#151）。
            //   **欄の名前は変えていない。** ビュー・リソース・E2E・ID 連携の login_hint に波及するため。
            return View(new AccountLoginViewModel
            {
                ReturnUrl = returnUrl,
                Email = loginHint,
                Fido2Data = "",
                SequenceNo = sequenceNo
            });
        }

        /// <summary>
        /// サインイン画面でサインイン
        /// POST: /Account/Login
        /// </summary>
        /// <param name="model">LoginViewModel</param>
        /// <param name="submitButtonName">string</param>
        /// <returns>ActionResultを非同期に返す</returns>
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Login(AccountLoginViewModel model, string submitButtonName)
        {
            AspNetId.SignInResult signInStatus = AspNetId.SignInResult.Failed;

            // AccountLoginViewModelの検証
            if (ModelState.IsValid)
            {
                // AccountLoginViewModelの検証に成功
                if (submitButtonName == "normal_signin")
                {
                    // 通常のサインイン

                    await this.SeedWebAuthnTestUserOnSignIn(model.Email);
                    await this.SeedLegacyPasswordTestUserOnSignIn(model.Email); // **E2E 専用の利用者だけ**（#575）

                    if (string.IsNullOrWhiteSpace(model.Email))
                    {
                        // **利用者名・メアドが無ければ、利用者を引かずに断る**（#525）。
                        //   以前は null のまま FindByNameAsync を呼び、例外（500。net48 版は例外のエラー画面）になっていた。
                        //   **欄の無い送信だけでなく、空の欄（既定の束ね方で null になる）でも起きていた。**
                        //   **`Email` に [Required] は付けない** — ID 連携・FIDO2 のサインインは同じ POST で
                        //   `Email` を送らないか、任意の login_hint として送るため。
                        ModelState.AddModelError("", Resources.AccountController.Login_Error);
                    }
                    else if (!string.IsNullOrWhiteSpace(model.Password))
                    {
                        // **利用者名とメアドの、どちらでも受ける**（#151）。
                        //   **`@` を含むならメアド**として引く（利用者名に `@` は禁じている）。
                        string uid = model.Email;

                        ApplicationUser user = UserIdentifier.LooksLikeEmail(uid)
                            ? await UserManager.FindByEmailAsync(uid)
                            : await UserManager.FindByNameAsync(uid);

                        if (user == null)
                        {
                            // **ログでは、居ない利用者だと分かるように書く**（画面は同じ文言。#654）
                            Logging.MyAuthenticationFailureTrace(
                                Logging.AuthMethod.Password, Logging.AuthFailureReason.UnknownUser, null, null, uid);

                            // メッセージを設定
                            ModelState.AddModelError("", Resources.AccountController.Login_Error);
                        }
                        else
                        {
                            // EmailConfirmedになっているか確認する。
                            if (await UserManager.IsEmailConfirmedAsync(user))
                            {
                                // **ID 連携だけでサインインさせるドメインの利用者は、パスワードでサインインさせない**（#639）。
                                //   **パスワードが合ったときだけ、理由を出す**（合わなければ今と同じ応答。利用者の有無と、
                                //   どのドメインが対象かを、パスワード無しで見分けさせない。#294）。
                                //   **サインインしない照合（CheckPasswordSignInAsync）を使う**ので、断る前にセッションを作らない。
                                //   失敗の数えとロックアウトは、PasswordSignInAsync と同じに扱う。
                                bool wasLockedOut = await UserManager.IsLockedOutAsync(user); // 失敗の行の理由を決める（#654）

                                if (!AccountLink.MaySignInWithoutIdFederation(user.Email))
                                {
                                    AspNetId.SignInResult checkedPassword = await SignInManager.CheckPasswordSignInAsync(
                                        user, model.Password, lockoutOnFailure: Config.UserLockoutEnabledByDefault);

                                    if (!checkedPassword.Succeeded)
                                    {
                                        return VerifySignInStatus(checkedPassword, model, user, Logging.AuthMethod.Password, wasLockedOut);
                                    }

                                    Logging.MyOperationTrace(string.Format(
                                        "Rejected a password sign-in of {0}({1}) because the domain of the e-mail address signs in only by an ID federation. (email_domains)",
                                        user.Id, user.UserName));

                                    ModelState.AddModelError("", Resources.AccountViews.SignInOnlyByIdFederation);
                                    return View(model);
                                }

                                // EmailConfirmed == true の場合、
                                // パスワード入力失敗回数でロックアウトするかは、設定（UserLockoutEnabledByDefault）で決める。
                                // **入力した値ではなく、引いた利用者の利用者名で署名する**（#151）。
                                //   **メアドで引いた場合、入力値は利用者名ではない。**
                                signInStatus = await SignInManager.PasswordSignInAsync(
                                    userName: user.UserName,                            // アカウント(UID)
                                    password: model.Password,                           // アカウント(PWD)
                                    isPersistent: model.RememberMe,                     // アカウント記憶
                                    lockoutOnFailure: Config.UserLockoutEnabledByDefault); // ロックアウト

                                return VerifySignInStatus(signInStatus, model, user, Logging.AuthMethod.Password, wasLockedOut);
                            }
                            else
                            {
                                // EmailConfirmed == false の場合、
                                //   **パスワードが合ったときだけ、メールを送って知らせる**（#294）。
                                //   合わなければ、利用者が居ないときと同じ応答にする
                                //   （**未確認のアカウントの有無を、パスワード無しで見分けさせない。メールも送らせない**）。
                                //   **失敗回数とロックアウトは、PasswordSignInAsync と同じに扱う。**
                                if (await UserManager.IsLockedOutAsync(user))
                                {
                                    Logging.MyAuthenticationFailureTrace(
                                        Logging.AuthMethod.Password, Logging.AuthFailureReason.LockedOut, user.Id, user.UserName, null);
                                    return View("Lockout");
                                }
                                else if (await UserManager.CheckPasswordAsync(user, model.Password))
                                {
                                    Logging.MyAuthenticationFailureTrace(
                                        Logging.AuthMethod.Password, Logging.AuthFailureReason.EmailNotConfirmed, user.Id, user.UserName, null);

                                    // メアド検証用のメールを送信して、
                                    await this.SendConfirmEmail(user);

                                    // メッセージを設定
                                    ModelState.AddModelError("", Resources.AccountController.Login_emailconfirm);
                                }
                                else
                                {
                                    if (Config.UserLockoutEnabledByDefault)
                                    {
                                        await UserManager.AccessFailedAsync(user);
                                    }

                                    Logging.MyAuthenticationFailureTrace(Logging.AuthMethod.Password,
                                        await UserManager.IsLockedOutAsync(user)
                                            ? Logging.AuthFailureReason.LockoutStarted : Logging.AuthFailureReason.WrongPassword,
                                        user.Id, user.UserName, null);

                                    // メッセージを設定
                                    ModelState.AddModelError("", Resources.AccountController.Login_Error);
                                }
                            }
                        }
                    }
                    else
                    {
                        // パスワード入力が無い
                    }
                }
                else if (submitButtonName == "id_federation_signin")
                {
                    //  **OIDC の ID 連携**（#286 でメソッドに分けた）。
                    //    **入力された値を、そのまま `login_hint` として上流へ渡す**（#151）。
                    //
                    //  **どの上流へ委譲するかは `IdpKey`**（#292）。
                    //    **空なら既定（先頭の 1 件）。**
                    return this.StartIdFederationByOidc(
                        model.Email,
                        IdFederationUpstreams.GetOrDefault(
                            model.IdpKey, IdFederationUpstream.Oidc),
                        model.ReturnUrl);   // **戻ってきたら、ここへ返す**（#294）
                }
                else if (submitButtonName == "id_federation_saml2_signin")
                {
                    //  **SAML2 の ID 連携**（#286）。
                    //    **押しても成立しない上流は、画面に出ていない**（`IsUsable`）。
                    return await this.StartIdFederationBySaml2(
                        IdFederationUpstreams.GetOrDefault(
                            model.IdpKey, IdFederationUpstream.Saml2),
                        model.ReturnUrl);   // **戻ってきたら、ここへ返す**（#294）
                }
                else if (submitButtonName == "webauthn_signin"
                    && Config.FIDOServerMode == FIDO.EnumFidoType.WebAuthn)
                {
                    // **WebAuthn のサインイン**（#137）。
                    //   **画面とは form post で 2 往復する**（`ffWebauthn.js`）。
                    //   - SequenceNo=0 : 利用者名 → AssertionOptions を返す
                    //   - SequenceNo=1 : 認証器が作った assertion → 検証してサインイン
                    if (model.SequenceNo == "0")
                    {
                        string temp = "";

                        try
                        {
                            JObject requestJSON = JsonConvert.DeserializeObject<JObject>(model.Fido2Data);

                            string username = (string)requestJSON[Const.WebAuthnRequestUserName];
                            //  **要求の `userVerification` は読まない**（#561。以前は、送られた値で利用者の確認を決めていた）。
                            //    **このサインインは 2FA を通らない**ので、利用者の確認は required に固定する（`WebAuthnHelper.UserVerification`）。
                            FIDO.WebAuthnHelper webAuthnHelper = new FIDO.WebAuthnHelper();
                            AssertionOptions options = webAuthnHelper.CredentialGetOptions(username);

                            // **Sessionに保存**（challenge を後で照合するため）
                            string optionsJson = options.ToJson();
                            HttpContext.Session.SetString(Const.WebAuthnSessionAssertionOptions, optionsJson);

                            temp = FIDO.WebAuthnHelper.ToOkJson(optionsJson);
                        }
                        catch (Exception e)
                        {
                            //  **障害対応のため、記録する**（#294）。
                            Logging.MyOperationTrace(string.Format(
                                Resources.Diagnostics.LogWebAuthnSignInFailed, LogSanitizer.Sanitize(e.Message, Const.LogDetailMaxLength)));
                            temp = FIDO.WebAuthnHelper.ToErrorJson(e);
                        }

                        ModelState.Clear();
                        model.SequenceNo = "1";
                        model.Fido2Data = temp;
                    }
                    else if (model.SequenceNo == "1")
                    {
                        string temp = "";

                        try
                        {
                            // **System.Text.Json で読む**（Newtonsoft だと byte[] が壊れる）。
                            AuthenticatorAssertionRawResponse clientResponse
                                = Stj.JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(model.Fido2Data);

                            FIDO.WebAuthnHelper webAuthnHelper = new FIDO.WebAuthnHelper();

                            // Sessionから復元
                            AssertionOptions options = AssertionOptions.FromJson(
                                HttpContext.Session.GetString(Const.WebAuthnSessionAssertionOptions));

                            // **失敗は例外で返る**（4.x に `Status` は無い）。
                            await webAuthnHelper.AuthenticatorAssertion(clientResponse, options);

                            // **一度使った challenge は捨てる**（使い回しを防ぐ）。
                            HttpContext.Session.Remove(Const.WebAuthnSessionAssertionOptions);

                            Fido2User fido2User = FIDO.DataProvider.GetUserByCredential(clientResponse.RawId);
                            ApplicationUser user = fido2User == null ? null : await UserManager.FindByNameAsync(fido2User.Name);

                            bool refusedOnlyByIdFederation = false;

                            if (user == null)
                            {
                                // 資格情報の持ち主が居ない（削除済みなど）
                                Logging.MyAuthenticationFailureTrace(
                                    Logging.AuthMethod.Passkey, Logging.AuthFailureReason.UnknownCredential, null, null, null);
                                signInStatus = AspNetId.SignInResult.Failed;
                            }
                            // **ID 連携だけでサインインさせるドメインの利用者は、パスキーでサインインさせない**（#639）。
                            //   assertion の検証を通った後（持ち主が分かってから）に断り、画面に理由を出す（2 段目の結果として返す）。
                            else if (!AccountLink.MaySignInWithoutIdFederation(user.Email))
                            {
                                Logging.MyOperationTrace(string.Format(
                                    "Rejected a passkey sign-in of {0}({1}) because the domain of the e-mail address signs in only by an ID federation. (email_domains)",
                                    user.Id, user.UserName));

                                refusedOnlyByIdFederation = true;
                                temp = FIDO.WebAuthnHelper.ToErrorJson(
                                    new InvalidOperationException(Resources.AccountViews.SignInOnlyByIdFederation));
                            }
                            // **ロックアウトの間も通す**（#569。脅威の一覧の THR-MPAS-BF-4）。
                            //   ロックアウトは、パスワード（と 2FA のコード）を当てる試みの失敗で掛かる。
                            //   パスキーは利用者の確認が必須の、当てられない要素なので（#561）、
                            //   **わざと間違えてほかの利用者をロックアウトさせても、パスキーを持つ利用者は入れる**ようにする。
                            //   （以前は、ロックアウトの間はパスキーのサインインも LockedOut で断っていた。
                            //    ロックアウトを掛ける管理の操作は無い（失敗の数えだけで掛かる））。
                            // 2FAは不要（デバイス特定されているため）
                            else
                            {
                                //  **パスキーでサインインした印を、チケットのプロパティに付ける**（#569。`TwoFactorRequirement`）。
                                //    **2FA を求める利用者（`RequireTwoFactorFor`）でも、このセッションは多要素として扱う。**
                                AuthenticationProperties properties = new AuthenticationProperties() { IsPersistent = false };
                                properties.Items[TwoFactorRequirement.SignedInWithKey] = TwoFactorRequirement.Passkey;

                                await SignInManager.SignInAsync(user, properties);
                                signInStatus = AspNetId.SignInResult.Success;
                            }

                            if (!refusedOnlyByIdFederation)
                            {
                                return VerifySignInStatus(signInStatus, model, user, Logging.AuthMethod.Passkey, false);
                            }
                        }
                        catch (Exception e)
                        {
                            //  **障害対応のため、記録する**（#294）。
                            Logging.MyOperationTrace(string.Format(
                                Resources.Diagnostics.LogWebAuthnSignInFailed, LogSanitizer.Sanitize(e.Message, Const.LogDetailMaxLength)));

                            //  **認証の失敗としても残す**（#654。上の行は障害対応のための文面）
                            Logging.MyAuthenticationFailureTrace(
                                Logging.AuthMethod.Passkey, Logging.AuthFailureReason.InvalidAssertion, null, null, null);
                            temp = FIDO.WebAuthnHelper.ToErrorJson(e);
                        }

                        ModelState.Clear();
                        model.SequenceNo = "2";
                        model.Fido2Data = temp;
                    }
                }
                else
                {
                    // 不明なボタン
                }
            }
            else
            {
                // AccountLoginViewModelの検証に失敗
            }

            // 再表示
            return View(model);
        }

        /// <summary>VerifySignInStatus</summary>
        /// <param name="signInStatus">SignInResult</param>
        /// <param name="model">AccountLoginViewModel</param>
        /// <param name="user">ApplicationUser</param>
        /// <param name="method">認証の手段（失敗の行に書く。#654）</param>
        /// <param name="wasLockedOut">試みの前からロックアウトされていたか（失敗の行の理由を決める。#654）</param>
        /// <returns>ActionResult</returns>
        private ActionResult VerifySignInStatus(AspNetId.SignInResult signInStatus, AccountLoginViewModel model, ApplicationUser user,
            string method, bool wasLockedOut)
        {
            // SignInStatus

            if (signInStatus.Succeeded)
            {
                // サインイン成功

                // テスト機能でSession["state"]のチェックを止めたので不要になった。
                // また、ManageControllerの方はログイン済みアクセスになるので。

                // セッションの初期化
                this.InitSessionAfterlogin();

                // オペレーション・トレース・ログ出力
                Logging.MyOperationTrace(string.Format("{0}({1}) has signed in.", user.Id, user.UserName));

                // Open-Redirect対策
                //   **RedirectToLocal が Url.IsLocalUrl で判定する**（空や外部の URL なら Home へ）。
                return RedirectToLocal(model.ReturnUrl);
            }
            else if (signInStatus.IsLockedOut)
            {
                // ロックアウト（**この失敗で掛かったか、前から掛かっていたかを分けて残す**。#654）
                Logging.MyAuthenticationFailureTrace(method,
                    wasLockedOut ? Logging.AuthFailureReason.LockedOut : Logging.AuthFailureReason.LockoutStarted,
                    user?.Id, user?.UserName, null);
                return View("Lockout");
            }
            else if (signInStatus.RequiresTwoFactor)
            {
                // EmailConfirmedとは別の2FAが必要。

                // 検証を求める（2FAなど）。
                return this.RedirectToAction(
                    "SendCode", new
                    {
                        ReturnUrl = model.ReturnUrl,  // 戻り先のURL
                        RememberMe = model.RememberMe // アカウント記憶
                    });
            }
            else // if (signInStatus.Failure)
            {
                // サインイン失敗 or その他
                //   **パスキーの失敗は、呼ぶ前に理由を付けて残している**（持ち主が居ない）。
                if (method == Logging.AuthMethod.Password)
                {
                    Logging.MyAuthenticationFailureTrace(
                        method, Logging.AuthFailureReason.WrongPassword, user?.Id, user?.UserName, null);
                }

                // "無効なログイン試行です。"
                ModelState.AddModelError("", Resources.AccountController.Login_Error);
                // 再表示
                return View(model);
            }
        }

        #endregion

        #region サインアウト


        /// <summary>
        /// サインアウトの確認の画面
        /// GET: /Account/Logout
        /// </summary>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **GET ではサインアウトしない**（状態を変える要求は POST で受ける。OWASP ASVS 5.0.0 3.5.3。#568）。
        /// **以前は GET でサインアウトしていた**ので、ほかのサイトが利用者をこの URL へ遷移させるだけで、
        /// その利用者のすべての端末のセッションが終わった（#559 で SecurityStamp を変えるようにした後）。
        /// 古いリンク・ブックマークのために、確認の画面（POST のボタン）を出す。
        /// </remarks>
        [HttpGet]
        [AllowAnonymous]
        [ActionName("Logout")]
        public ActionResult LogoutConfirm()
        {
            if (!User.Identity.IsAuthenticated)
            {
                // サインインしていなければ、することが無い
                return RedirectToAction("Index", "Home");
            }

            return View("Logout");
        }

        /// <summary>
        /// サインアウト
        /// POST: /Account/Logout
        /// </summary>
        /// <returns>ActionResult(RedirectToAction)</returns>
        /// <remarks>**偽造防止のトークンを確かめる**（#568）。</remarks>
        [HttpPost]
        [AllowAnonymous] // 空振りできるように。
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Logout()
        {
            List<string> iframeUrls = new List<string>();

            if (User.Identity.IsAuthenticated) // 空振りできるように。
            {
                // **OP のセッションを終わらせる**（#310）
                iframeUrls = this.ClearOpSession();

                // **その端末のセッションだけを終える**（#579。人の判断）。**記録は、サインアウトの事象で消す**（`UserSessionProvider`）。
                //   **#559 から #579 までは、ここで SecurityStamp を変え、すべての端末のセッションを終えていた。**

                // サインアウト（Cookieの削除）
                await SignInManager.SignOutAsync(); // DefaultAuthenticationTypes.ApplicationCookie);

                // オペレーション・トレース・ログ出力
                //   **Cookie が残ったまま利用者が消されていることがある**（居なければ書かない）。
                ApplicationUser user = await UserManager.GetUserAsync(User);
                if (user != null)
                    Logging.MyOperationTrace(string.Format("{0}({1}) has signed out.", user.Id, user.UserName));
            }

            // **ブラウザ経由で伝える**（#310。**伝える先が無ければ、そのまま戻る**）
            ActionResult frontChannel = this.FrontChannelLogoutView(
                iframeUrls, Url.Action("Index", "Home"));
            if (frontChannel != null) return frontChannel;

            // リダイレクト "Index", "Home"へ
            return RedirectToAction("Index", "Home");
        }

        #endregion

        #region RP-Initiated Logout（#232）

        /// <summary>
        /// RP からのログアウト要求（初期表示・GET）
        /// GET: /end_session
        /// </summary>
        /// <returns>ActionResult</returns>
        /// <remarks>**GET と POST の両方を受けることが MUST**（RP-Initiated Logout 1.0 §2）。</remarks>
        [HttpGet]
        [AllowAnonymous] // 空振りできるように（§4 : サインインしていなくてもエラーではない）。
        public async Task<ActionResult> EndSession()
        {
            return await this.EndSessionCore(
                Request.Query[OAuth2AndOIDCConst.id_token_hint],
                Request.Query[OAuth2AndOIDCConst.client_id],
                Request.Query[OAuth2AndOIDCConst.post_logout_redirect_uri],
                Request.Query[OAuth2AndOIDCConst.state],
                false);
        }

        /// <summary>
        /// RP からのログアウト要求（POST）
        /// POST: /end_session
        /// </summary>
        /// <param name="formData">IFormCollection</param>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **RP のサイトからの POST には、認証 Cookie（`SameSite=Lax`）が付かない**（#455）。
        /// **以前はサインインしていないと見て、ログアウトせずに RP へ戻していた**（RP はログアウトできたと受け取り、OP のセッションが残った）。
        /// **サインインが見えなければ、同じサイトのページから同じ口へ送り直させる**（同じサイトからの POST には `Lax` の Cookie が付く）。
        /// **送り直した要求（印 `Const.EndSessionResubmitted` がある）は送り直さない**（本当に未サインインなら、従来どおり）。
        /// 認証 Cookie の `SameSite` は変えない（ほかの口へ影響させない）。
        /// </remarks>
        [HttpPost]
        [AllowAnonymous]
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5391:Use antiforgery tokens in ASP.NET Core MVC controllers", Justification = "RP のサイトから届く POST のログアウト要求（RP-Initiated Logout 1.0 §2）。偽造防止のトークンは付けられない（同じサイトから送り直させる。#455）。#602")]
        public async Task<ActionResult> EndSession(IFormCollection formData)
        {
            if (!User.Identity.IsAuthenticated && !formData.ContainsKey(Const.EndSessionResubmitted))
            {
                return this.EndSessionResubmitView(
                    formData[OAuth2AndOIDCConst.id_token_hint],
                    formData[OAuth2AndOIDCConst.client_id],
                    formData[OAuth2AndOIDCConst.post_logout_redirect_uri],
                    formData[OAuth2AndOIDCConst.state]);
            }

            return await this.EndSessionCore(
                formData[OAuth2AndOIDCConst.id_token_hint],
                formData[OAuth2AndOIDCConst.client_id],
                formData[OAuth2AndOIDCConst.post_logout_redirect_uri],
                formData[OAuth2AndOIDCConst.state],
                false);
        }

        /// <summary>POST の `/end_session` を、同じサイトのページから送り直させる画面（#455）</summary>
        /// <param name="idTokenHint">id_token_hint</param>
        /// <param name="clientId">client_id</param>
        /// <param name="postLogoutRedirectUri">post_logout_redirect_uri</param>
        /// <param name="state">state</param>
        /// <returns>ActionResult</returns>
        /// <remarks>**受けた値を、そのまま詰める**（判定は送り直した要求で行う）。送り先は自分の口（PathBase を付ける）。</remarks>
        private ActionResult EndSessionResubmitView(
            string idTokenHint, string clientId, string postLogoutRedirectUri, string state)
        {
            ViewBag.Action = Url.Content("~" + Config.OAuth2EndSessionEndpoint);
            ViewBag.IdTokenHint = idTokenHint;
            ViewBag.ClientId = clientId;
            ViewBag.PostLogoutRedirectUri = postLogoutRedirectUri;
            ViewBag.State = state;

            return View("EndSessionResubmit");
        }

        /// <summary>
        /// 確認画面（EndSession）からの応答
        /// POST: /Account/EndSessionConfirm
        /// </summary>
        /// <param name="formData">IFormCollection</param>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **こちらは画面からの応答なので、CSRF のトークンを検証する。**
        /// RP からの /end_session はトークンを持てないので、そちらでは検証しない
        /// （**確認を求めること自体が、勝手なログアウトへの対策**。§6）。
        /// </remarks>
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> EndSessionConfirm(IFormCollection formData)
        {
            if (!formData.ContainsKey("allow"))
            {
                // 「いいえ」。ログアウトしない（RP へも戻さない）。
                return RedirectToAction("Index", "Home");
            }

            return await this.EndSessionCore(
                formData[OAuth2AndOIDCConst.id_token_hint],
                formData[OAuth2AndOIDCConst.client_id],
                formData[OAuth2AndOIDCConst.post_logout_redirect_uri],
                formData[OAuth2AndOIDCConst.state],
                true);
        }

        /// <summary>ログアウト要求の本体（GET / POST / 確認の応答で共通）</summary>
        /// <param name="idTokenHint">id_token_hint</param>
        /// <param name="clientId">client_id</param>
        /// <param name="postLogoutRedirectUri">post_logout_redirect_uri</param>
        /// <param name="state">state</param>
        /// <param name="confirmed">利用者が確認画面で「はい」を押したか</param>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **判定は CmnLogoutEndpoint.ReceiveEndSessionRequest（両アプリ共通）。**
        /// ここは「確認画面を出すか」「サインアウト」「リダイレクト」だけを行う。
        /// </remarks>
        private async Task<ActionResult> EndSessionCore(
            string idTokenHint, string clientId,
            string postLogoutRedirectUri, string state, bool confirmed)
        {
            bool signedIn = User.Identity.IsAuthenticated;

            CmnLogoutEndpoint.ReceiveEndSessionRequest(
                idTokenHint, clientId, postLogoutRedirectUri, state,
                signedIn ? User.Identity.Name : "",
                out bool verified, out string redirectUri,
                out string err, out string errDescription);

            // **利用者に確認しなければならない場合**（§2 の MUST / §6）。
            //   - id_token_hint が無い、または現在のセッションの利用者と一致しない
            //   - 要求に誤りがある（RP へは戻さないので、画面で知らせる。§4）
            //   **サインインしていなければ、消すものが無いので確認しない**（§4 : エラーではない）。
            if (!confirmed && signedIn && (!verified || !string.IsNullOrEmpty(err)))
            {
                ViewBag.IdTokenHint = idTokenHint;
                ViewBag.ClientId = clientId;
                ViewBag.PostLogoutRedirectUri = postLogoutRedirectUri;
                ViewBag.State = state;
                ViewBag.Error = errDescription;

                return View("EndSession");
            }

            List<string> iframeUrls = new List<string>();

            if (signedIn)
            {
                // **OP のセッションを終わらせる**（#310）
                iframeUrls = this.ClearOpSession();

                // **その端末のセッションだけを終える**（#579。人の判断）。**記録は、サインアウトの事象で消す**（`UserSessionProvider`）。
                //   **#559 から #579 までは、ここで SecurityStamp を変え、すべての端末のセッションを終えていた。**

                // サインアウト（Cookieの削除）
                await SignInManager.SignOutAsync();

                // オペレーション・トレース・ログ出力
                ApplicationUser user = await UserManager.GetUserAsync(User);
                if (user != null)
                    Logging.MyOperationTrace(string.Format(
                        "{0}({1}) has signed out by RP-Initiated Logout.", user.Id, user.UserName));
            }

            // **ブラウザ経由で伝える**（#310）。
            //   **画面を挟んでから、戻り先へ進む**（**進む先は、ここで決める**）。
            //   **伝える先が無ければ、直に戻る。**
            ActionResult frontChannel = this.FrontChannelLogoutView(
                iframeUrls,
                string.IsNullOrEmpty(redirectUri) ? Url.Action("Index", "Home") : redirectUri);
            if (frontChannel != null) return frontChannel;

            if (!string.IsNullOrEmpty(redirectUri))
            {
                // **戻してよいと判定できた場合だけ**（§3）。
                return Redirect(redirectUri);
            }

            return RedirectToAction("Index", "Home");
        }

        #endregion
    }
}
