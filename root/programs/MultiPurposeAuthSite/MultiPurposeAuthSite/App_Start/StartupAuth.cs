//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：StartupAuth
//* クラス日本語名  ：認証の構成（テンプレート）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/04/24  西野 大介         新規
//*  2026/09/11  玄人 幸道         OAuth2 / OIDC の API の 401 を、ログイン画面への 302 に変えない（#196）
//*  2026/09/30  玄人 幸道         Google の email_verified をクレームに写す（#140 の段階 1）
//*  2026/09/30  玄人 幸道         Facebook / Twitter の外部ログインの登録を削除（#249）
//*  2026/09/30  玄人 幸道         認証 Cookie の名前を設定できるようにした（#250 の段階 4）
//*  2026/09/30  玄人 幸道         認証 Cookie の名前に接頭辞を付けられるようにした（#255）
//*  2026/11/18  玄人 幸道         外部ログイン（Microsoft アカウント・Google）のプロキシの組を、設定（ProxyForExternalLogin）で選ぶようにした（#406）
//*  2026/12/17  玄人 幸道         認証・外部ログイン・2FA の Cookie に、Secure の強制と __Host- を掛け、認証 Cookie を SameSite=Lax にした（ASVS 5.0.0 3.3。#566）
//*  2026/12/18  玄人 幸道         認証 Cookie の確かめで、サインインのセッションの絶対の上限を確かめ、サインインのときに時刻を書くようにした（AuthCookieAbsoluteExpiresFromHours。OWASP ASVS 5.0.0 7.3.2。#568）
//*  2026/12/21  玄人 幸道         サインインしたセッションを記録し、記録の無いチケットを断り、サインアウトでその端末の記録だけを消すようにした（#579）
//*  2027/01/01  玄人 幸道         外部ログインの handler を CommonLibrary（OutboundCertificateRevocation）で作り、相手の証明書の失効を設定で確かめる（#618）
//*  2027/01/02  玄人 幸道         例外を操作ログに書くとき、ToString()（複数行）ではなく Logging.ExceptionSummary（1 行）で書く（操作ログは行を 1 行に保つ。#657）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Entity;
using MultiPurposeAuthSite.Manager;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Network;
using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Util.IdP;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Claims;
using System.Threading.Tasks;
using System.Web.Http;
using System.Web.Http.Routing;

using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;

using Owin;
using Microsoft.Owin;
using Microsoft.Owin.Security;
using Microsoft.Owin.Security.Cookies;
using Microsoft.Owin.Security.OAuth;
using Microsoft.Owin.Security.MicrosoftAccount;
using Microsoft.Owin.Security.Google;
using Newtonsoft.Json.Linq;
using Microsoft.Owin.Security.Facebook;
using Microsoft.Owin.Security.Twitter;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// StartupAuth.Configure
    /// </summary>
    /// <remarks>
    /// 認証に関するOWINミドルウェアの設定を行う。
    /// </remarks>
    public class StartupAuth
    {
        #region member variable
        
        /// <summary>OAuthAuthorizationServerOptions</summary>
        public static OAuthAuthorizationServerOptions OAuthOptions { get; private set; }

        #endregion

        /// <summary>
        /// 認証設定の詳細については、http://go.microsoft.com/fwlink/?LinkId=301864 を参照してください
        /// 
        /// Code! MVC 5 App with Facebook, Twitter, LinkedIn
        /// and Google OAuth2 Sign-on (C#) | The ASP.NET Site
        /// http://www.asp.net/mvc/overview/security/create-an-aspnet-mvc-5-app-with-facebook-and-google-oauth2-and-openid-sign-on
        /// </summary>
        /// <param name="app">app</param>
        public static void Configure(IAppBuilder app)
        {
            // 1 要求につき 1 インスタンスのみを使用するように
            // DB コンテキスト、ユーザー マネージャー、サインイン マネージャーを構成します。

            // Add to OwinContext.

            #region AuthenticationType

            // AuthenticationType:
            //   ClaimsIdentity生成時や、AuthenticationTicket取得時に指定する。

            // --------------------------------------------------
            // OAuthDefaultsクラス (Microsoft.Owin.Security)
            // https://msdn.microsoft.com/ja-jp/library/microsoft.owin.security.oauth.oauthdefaults.aspx
            // --------------------------------------------------
            // - OAuthDefaults.AuthenticationType フィールド (Microsoft.Owin.Security.OAuth)
            //   https://msdn.microsoft.com/ja-jp/library/microsoft.owin.security.oauth.oauthdefaults.authenticationtype.aspx
            //   OAuthBearerAuthenticationOptions と OAuthAuthorizationServerOptions の AuthenticationType プロパティの既定値。
            //   - AuthenticationOptions.AuthenticationType プロパティ (Microsoft.Owin.Security)
            //     https://msdn.microsoft.com/ja-jp/library/dn300391.aspx
            //   - AuthenticationOptions.AuthenticationType プロパティ (Microsoft.Owin.Security)
            //     https://msdn.microsoft.com/ja-jp/library/dn300391.aspx
            // --------------------------------------------------

            // --------------------------------------------------
            // DefaultAuthenticationTypes クラス (Microsoft.AspNet.Identity)
            // https://msdn.microsoft.com/ja-jp/library/microsoft.aspnet.identity.defaultauthenticationtypes.aspx
            // --------------------------------------------------
            // - ApplicationCookie
            //   Forms認証用 Cookie認証チケット
            //   https://msdn.microsoft.com/ja-jp/library/microsoft.aspnet.identity.defaultauthenticationtypes.applicationcookie.aspx
            // - TwoFactorRememberBrowserCookie
            //   Browser認証用 Cookie認証チケット
            //   https://msdn.microsoft.com/en-us/library/microsoft.aspnet.identity.defaultauthenticationtypes.twofactorrememberbrowsercookie.aspx
            // - TwoFactorCookie
            //   TwoFactor認証用 Cookie認証チケット
            //   https://msdn.microsoft.com/en-us/library/microsoft.aspnet.identity.defaultauthenticationtypes.twofactorcookie.aspx
            // - ExternalCookie
            //   外部ログイン Cookie認証チケット
            //   /userinfoやid_tokenの情報をCookieに格納してある。
            //   https://msdn.microsoft.com/ja-jp/library/microsoft.aspnet.identity.defaultauthenticationtypes.externalcookie.aspx
            // - ExternalBearer
            //   Bearer TokenのUnprotectする際、ClaimsIdentityに指定。
            //   https://msdn.microsoft.com/ja-jp/library/microsoft.aspnet.identity.defaultauthenticationtypes.externalbearer.aspx
            // --------------------------------------------------

            #endregion

            #region EntityFramework
            //app.CreatePerOwinContext(ApplicationDbContext.Create);
            #endregion

            #region EntityFramework以外

            #region UserStore, ApplicationUserManager, RoleManager, SignInManagerのOwinContextを生成

            // UserStoreのOwinContextを生成
            app.CreatePerOwinContext<UserStore>(() => new UserStore());

            // ApplicationUserManagerのOwinContextを生成
            // 以下を設定する
            // - ユーザ名検証
            // - パスワード検証
            // - ユーザ ロックアウト
            // - 2FAプロバイダ
            // - 暗号化プロバイダ
            app.CreatePerOwinContext<ApplicationUserManager>(ApplicationUserManager.Create);
            
            // ApplicationRoleManagerのOwinContextを生成
            app.CreatePerOwinContext<ApplicationRoleManager>(ApplicationRoleManager.Create);
            
            // ApplicationSignInManagerのOwinContextを生成
            app.CreatePerOwinContext<ApplicationSignInManager>(ApplicationSignInManager.Create);
            
            #endregion

            #region UseCookieAuthenticationのOwinContextを生成

            // 次を設定
            // - AuthenticationType
            // - LoginPath
            // - Provider
            // - SecurityStamp

            // Enable the application to use a cookie to store information for the signed in user.
            // and to use a cookie to temporarily store information about a user logging in with a third party login provider configure the sign in cookie.

            // アプリケーションがユーザのサイン・イン情報をCookie認証チケットに一時的に保存するようにします。
            // また、サードパーティのプロバイダでログインするユーザ情報もCookie認証チケットを使用してできるようにします。
            // Cookie 認証の既定のリダイレクト（Ajax の扱いを含む）。下の OnApplyRedirect から呼ぶ（#196）。
            System.Action<CookieApplyRedirectContext> defaultApplyRedirect =
                new CookieAuthenticationProvider().OnApplyRedirect;

            CookieAuthenticationOptions cookieOptions = new CookieAuthenticationOptions
            {
                AuthenticationType = DefaultAuthenticationTypes.ApplicationCookie,  // 認証タイプを設定する。
                LoginPath = new PathString("/Account/Login"),                       // ログイン画面のパスを設定する。
                
                Provider = new CookieAuthenticationProvider                         // 認証プロバイダを設定する(ICookieAuthenticationProvider の既定の実装)。
                {
                    #region SecurityStamp

                    // Enables the application to validate the security stamp when the user logs in.
                    // This is a security feature which is used when you change a password or add an external login to your account.

                    // ユーザーがログインするときにセキュリティ スタンプを検証するように設定します。
                    // これはセキュリティ機能の 1 つであり、パスワードを変更するときやアカウントに外部ログインを追加するときに使用されます。

                    // --------------------------------------------------
                    // SecurityStampValidator.OnValidateIdentity
                    // --------------------------------------------------
                    // パスワードの変更や、外部ログインを追加した際に、全てのログインセッションを
                    // 無効化できるようCookie認証チケットに、ログインに紐付くセキュリティスタンプを埋め込んでいる。
                    // http://kendik.hatenablog.com/entry/2014/08/17/212645
                    // --------------------------------------------------
                    //  **その前に、セッションの絶対の上限を確かめる**（OWASP ASVS 5.0.0 7.3.2。#568。`SessionLifetime`）。
                    //    **以前は、スライドで延び続け、使い続ける限りサインインしたままだった。**
                    OnValidateIdentity = StartupAuth.ValidateSessionLifetime(
                        SecurityStampValidator.OnValidateIdentity<ApplicationUserManager, ApplicationUser>(
                        // SecurityStampValidatorによる検証の間隔
                        validateInterval: Config.SecurityStampValidateIntervalFromSeconds,
                        // ClaimsIdentityを返すdelegate
                        regenerateIdentity: (manager, user) => user.GenerateUserIdentityAsync(manager))),

                    //  **サインインするとき（チケットを作るとき）に、サインインした時刻を書く**（#568）。
                    //    SecurityStamp の確かめの作り直しは、いまのプロパティでサインインし直すので、時刻を引き継ぐ。
                    //  **セッションの記録を作り、識別子をチケットに書く**（#579。`UserSessionProvider`）。
                    //    管理画面の再サインインは、いまの記録を引き継ぐ。SecurityStamp の確かめの作り直しは、チケットにある識別子を使い続ける。
                    OnResponseSignIn = context =>
                    {
                        SessionLifetime.OnSigningIn(context.Properties.Dictionary,
                            context.OwinContext.Get<string>(SessionLifetime.CarryOverKey), DateTimeOffset.UtcNow);

                        UserSessionProvider.OnSigningIn(context.Properties.Dictionary,
                            context.Identity?.GetUserId(),
                            context.Identity?.FindFirst(UserSessionProvider.SecurityStampClaimType)?.Value,
                            context.OwinContext.Get<string>(UserSessionProvider.CarryOverKey),
                            context.OwinContext.Get<string>(UserSessionProvider.CurrentKey),
                            context.Request.Headers["User-Agent"],
                            context.Request.RemoteIpAddress);
                    },

                    //  **サインアウトで、その端末のセッションの記録だけを消す**（#579。人の判断）。
                    //    **#559 から #579 までは、サインアウトで SecurityStamp を変え、すべての端末のセッションを終えていた。**
                    OnResponseSignOut = context =>
                    {
                        string sessionId = context.OwinContext.Get<string>(UserSessionProvider.CurrentKey);

                        if (!string.IsNullOrEmpty(sessionId))
                        {
                            try
                            {
                                UserSessionProvider.Delete(sessionId);
                                context.OwinContext.Set<string>(UserSessionProvider.CurrentKey, null);
                            }
                            catch (Exception ex)
                            {
                                //  **消せなくても、サインアウトは続ける**（Cookie は消す。記録は掃除で消える）。
                                Logging.MyOperationTrace("The sign-in session could not be ended on sign-out: " + Logging.ExceptionSummary(ex));
                            }
                        }
                    },
                        
                    #endregion

                    #region ApplyRedirect

                    // Web API（/token など）が返す 401 を、ログイン画面への 302 に書き換えない（#196）。
                    // Cookie 認証は、既定では 401 の応答を LoginPath へのリダイレクトに変える。
                    // 画面には都合がよいが、API の 401（invalid_client など）が 302 になり、
                    // クライアントは認証の失敗を読み取れなくなる（net10.0 版には、この書き換えが無い）。
                    OnApplyRedirect = context =>
                    {
                        if (!StartupAuth.IsWebApiRequest(context.Request))
                        {
                            defaultApplyRedirect(context);
                        }
                    }

                    #endregion
                },

                // Cookie認証チケットの有効期限
                ExpireTimeSpan = Config.AuthCookieExpiresFromHours,
                // Cookie認証チケットの有効期限を半分過ぎた祭の要求で再発行(Sliding)される。
                SlidingExpiration = Config.AuthCookieSlidingExpiration,

                // **SameSite は Lax にする**（#566。ASVS 5.0.0 3.3.2）。**以前は属性が無く**、ブラウザの既定に任せていた
                //   （Chrome は Lax として扱うが、作られてから 2 分は別のサイトからの POST にも付けた）。
                //   net10.0 版（部品の既定の Lax）とそろえる。**別のサイトからの POST の口は、認証 Cookie に頼らない**（#455・#456）。
                CookieSameSite = Microsoft.Owin.SameSiteMode.Lax,

                // **Secure は、配備の強制（`Web.config` の `<httpCookies requireSSL>`）に従う**（#566）。
                CookieSecure = StartupAuth.CookieSecureOf(),
            };

            // **Cookie の名前を設定で変えられるようにする**（#250 の段階 4）。
            //   **空なら既定のまま**（Owin の `.AspNet.ApplicationCookie`）。
            //   **同じホストに 2 つ立てるときだけ指定する**
            //   （Cookie のスコープにポートは入らないため、
            //     上流と下流を同じホストで動かすと、同名の Cookie が奪い合いになる）。
            if (!string.IsNullOrEmpty(Config.AuthCookieName))
            {
                cookieOptions.CookieName = Config.AuthCookieName;
            }

            // **接頭辞を掛ける**（#255）。**名前を決めた後に付ける。**
            //   **先頭の `.` の後ろに入る**ので、`.AspNet.ApplicationCookie` は
            //   `.upstream_AspNet.ApplicationCookie` になる。
            //   **Secure を強制する配備では、`CookieNamePrefix` が空でも掛け、先頭に `__Host-` が付く**（#566）。
            //
            //   **Owin は UseCookieAuthentication の中で既定名を決める**ため、
            //   **ここではまだ CookieName が null のことがある**（実測。null を戻すと
            //   ArgumentNullException で起動できない）。
            //   **null のときは、枠組みと同じ規則で組み立ててから**掛ける。
            if (Config.CookieNamesArePrefixed)
            {
                string baseCookieName = string.IsNullOrEmpty(cookieOptions.CookieName)
                    ? CookieAuthenticationDefaults.CookiePrefix + cookieOptions.AuthenticationType
                    : cookieOptions.CookieName;

                cookieOptions.CookieName = Config.PrefixedCookieName(baseCookieName);
            }

            app.UseCookieAuthentication(cookieOptions);

            #endregion

            #region UseExternalSignInCookieのOwinContextを生成

            // 外部アイデンティティのためOWINミドルウェアベースの
            // Cookie認証を使用するようにアプリケーションを設定します。
            //
            // **`UseExternalSignInCookie` と同じことを、名前と Secure を指定して行う**（#566）。
            //   **部品の拡張メソッドは、名前（`.AspNet.` ＋ 種類）と Secure（要求に合わせる）を変えられない**ので、
            //   接頭辞（`CookieNamePrefix`・`__Host-`）と Secure の強制を掛けられなかった。
            app.SetDefaultSignInAsAuthenticationType(DefaultAuthenticationTypes.ExternalCookie);
            app.UseCookieAuthentication(StartupAuth.PassiveCookieOptions(
                DefaultAuthenticationTypes.ExternalCookie, TimeSpan.FromMinutes(5)));

            #endregion

            #region UseTwoFactor(2FA)のOwinContextを生成

            #region SignInCookie（2FAのCookie認証チケット）

            // Enables the application to temporarily store user information when they are verifying the second factor in the two-factor authentication process.
            // 2FAプロセスにおいて第 2 認証要素を検証しているユーザの情報を一時的に格納するようにします。
            //
            // **`UseTwoFactorSignInCookie` と同じことを、名前と Secure を指定して行う**（#566。上の外部ログインと同じ理由）。
            app.UseCookieAuthentication(StartupAuth.PassiveCookieOptions(
                DefaultAuthenticationTypes.TwoFactorCookie, Config.TwoFactorCookieExpiresFromHours));

            #endregion

            #region RememberBrowserCookie（2FAのブラウザ記憶）

            // Enables the application to remember the second login verification factor such as phone or email.
            // Once you check this option, your second step of verification during the login process will be remembered on the device where you logged in from.
            // This is similar to the RememberMe option when you log in.

            // 電話や電子メールなど2FAのログイン検証係数を記憶するようにアプリケーションを設定します。
            // このオプションをチェックすると、ログイン時プロセスの第二検証ステップでログインデバイス上に記憶されます。
            // これは、ログイン時の「このアカウントを記憶する」オプションに似ています。

            //
            // **`UseTwoFactorRememberBrowserCookie` と同じことを、名前と Secure を指定して行う**（#566。期限は部品の既定のまま）。
            app.UseCookieAuthentication(StartupAuth.PassiveCookieOptions(
                DefaultAuthenticationTypes.TwoFactorRememberBrowserCookie, null));

            #endregion

            #endregion

            #region Use(External)AuthenticationのOwinContextを生成
            
            // c# - Get E-mail of User Authenticated with Microsoft Account in ASP.NET Identity - Stack Overflow
            // http://stackoverflow.com/questions/22229593/get-e-mail-of-user-authenticated-with-microsoft-account-in-asp-net-identity

            #region MicrosoftAccountAuthentication

            if (Config.MicrosoftAccountAuthentication)
            {
                MicrosoftAccountAuthenticationOptions options = new MicrosoftAccountAuthenticationOptions
                {
                    //  **プロキシの組は設定 `ProxyForExternalLogin` で選ぶ**（既定 `Internet`。#406）。
                    //    **組のプロキシが無ければ OS の既定のプロキシ、`None` なら直接**（以前は `UseInternetProxy=false` で直接だった）。
                    //  **相手の証明書の失効を確かめるかは `CheckCertificateRevocationForExternalLogin`**（#618。handler は CommonLibrary で作る）。
                    BackchannelHttpHandler = OutboundCertificateRevocation.CreateExternalLoginHandler(),
                    ClientId = Config.MicrosoftAccountAuthenticationClientId,
                    ClientSecret = Config.MicrosoftAccountAuthenticationClientSecret
                };
                // スコープを追加する。
                //// https://stackoverflow.com/questions/48933675/microsoft-grap-wl-signin-scope
                //options.Scope.Add("wl.basic");
                //options.Scope.Add("wl.emails");

                // MicrosoftAccountAuthenticationの有効化
                app.UseMicrosoftAccountAuthentication(options);
            }

            #endregion

            #region GoogleAuthentication
            
            if (Config.GoogleAuthentication)
            {
                GoogleOAuth2AuthenticationOptions options = new GoogleOAuth2AuthenticationOptions
                {
                    //  **プロキシの組・失効の確かめは、Microsoft アカウントと同じ**（#406・#618）。
                    BackchannelHttpHandler = OutboundCertificateRevocation.CreateExternalLoginHandler(),
                    ClientId = Config.GoogleAuthenticationClientId,
                    ClientSecret = Config.GoogleAuthenticationClientSecret,

                    // **email_verified をクレームに写す**（#140 の段階 1）。
                    //   Google は userinfo で email_verified を返すが、
                    //   **Owin の Google プロバイダはクレームにしない**ので、ここで足す。
                    //   これが無いと、**Google はメアドを検証しているのに**
                    //   「言っていない」扱いになり、既存アカウントへのリンクが拒否される
                    //   （判定は Extensions.Sts.AccountLink）。
                    //
                    //   **他の 3 つ（Microsoft / Facebook / Twitter）には足さない。**
                    //     Microsoft : Graph の /me に相当するクレームが無い
                    //     Facebook  : verified はアカウントの検証で、メアドの検証ではない
                    //     Twitter   : メアド自体が返らないのが普通
                    Provider = new GoogleOAuth2AuthenticationProvider
                    {
                        OnAuthenticated = (context) =>
                        {
                            // **ここで落ちてもサインインを止めない**（#140 の段階 1）。
                            //   このクレームは**付加情報**であり、**無ければ「検証済みでない」として
                            //   扱われるだけ**（判定は Extensions.Sts.AccountLink）。
                            //   **安全側に倒れる**ので、例外でサインイン全体を壊す理由が無い。
                            //   **握り潰さず、必ずログに残す。**
                            try
                            {
                                // **綴りが 2 つある。**
                                //   OIDC の userinfo（oauth2/v3）は `email_verified`、
                                //   Google 独自の userinfo（oauth2/v2）は **`verified_email`** を返す。
                                //   **Owin の実装がどちらを叩くかに依存させない**ため、両方を見る
                                //   （net10.0 の ClaimActions は `email_verified` で足りている）。
                                //
                                //   **JToken を string にキャストしない。**
                                //   値は JSON の真偽値で来るため、キャストは型によって例外になりうる。
                                //   ToString() で文字列にする
                                //   （"True" / "true" のどちらでも、判定側の bool.TryParse が読む）。
                                JToken emailVerifiedToken = null;

                                if (context.User != null)
                                {
                                    emailVerifiedToken =
                                        context.User[OAuth2AndOIDCConst.email_verified]
                                        ?? context.User["verified_email"];
                                }

                                if (emailVerifiedToken != null)
                                {
                                    string emailVerified = emailVerifiedToken.ToString();

                                    if (!string.IsNullOrEmpty(emailVerified))
                                    {
                                        context.Identity.AddClaim(new Claim(
                                            OAuth2AndOIDCConst.email_verified, emailVerified));
                                    }
                                }
                                else
                                {
                                    // **何が返っているかが分からないと、次の一手が決められない。**
                                    //   **キー名だけ**を出す（値は出さない。個人情報を書かないため）。
                                    Logging.MyOperationTrace(
                                        "Google returned neither email_verified nor verified_email. "
                                        + "Keys = ["
                                        + ((context.User == null) ? "(User is null)"
                                            : string.Join(", ", context.User.Properties()
                                                .Select(x => x.Name)))
                                        + "]. The account will not be linked by e-mail address.");
                                }
                            }
                            catch (Exception ex)
                            {
                                Logging.MyOperationTrace(
                                    "Failed to copy email_verified from Google: " + Logging.ExceptionSummary(ex));
                            }

                            return Task.FromResult(0);
                        }
                    }
                };
                // スコープを追加する。
                options.Scope.Add(OAuth2AndOIDCConst.Scope_Openid);
                options.Scope.Add(OAuth2AndOIDCConst.Scope_Profile);
                options.Scope.Add(OAuth2AndOIDCConst.Scope_Email);

                // GoogleAuthenticationの有効化
                app.UseGoogleAuthentication(options);
            }

            #endregion

            #region FacebookAuthentication

            // **Facebook / Twitter は取り下げた**（#249）。
            //   **動かないからではなく、維持コストが便益に見合わないため。**
            //   ・**この 2 つだけ、メアドを取るための専用コードを抱えていた**
            //     （Facebook は Graph の /me、Twitter は api.twitter.com/1.1）。
            //     Google / Microsoft Account は ClientId / ClientSecret を渡すだけで済む
            //   ・両アプリに二重にあり、**外部 API が変わるたびに追随の判断が要る**
            //   ・#140 の段階 1（C-23）以降、**検証済みのメアドを示せないので、
            //     既存アカウントへの自動リンクができない側に固定される**
            //
            //   **削除せずコメントアウトにしてある。**
            //   判断が変われば戻せるように、**パッケージ参照と設定キーも残してある。**
            //if (Config.FacebookAuthentication)
            //{
            //    FacebookAuthenticationOptions options = new FacebookAuthenticationOptions
            //    {
            //        BackchannelHttpHandler = new WebRequestHandler()
            //        {
            //            Proxy = CreateProxy.GetInternetProxy(),
            //            UseProxy = Config.UseInternetProxy
            //        },
            //        AppId = Config.FacebookAuthenticationClientId,
            //        AppSecret = Config.FacebookAuthenticationClientSecret,
            //        Provider = new FacebookAuthenticationProvider
            //        {
            //            OnAuthenticated = context =>
            //            {
            //                context.Identity.AddClaim(new System.Security.Claims.Claim("FacebookAccessToken", context.AccessToken));
            //                return Task.FromResult(true);
            //            }
            //        }
            //    };
            //    // スコープを追加する。
            //    options.Scope.Add(OAuth2AndOIDCConst.Scope_Email);

            //    // FacebookAuthenticationの有効化
            //    app.UseFacebookAuthentication(options);
            //}

            #endregion

            #region TwitterAuthentication

            // **取り下げた**（#249。理由は上の FacebookAuthentication の節）。
            //if (Config.TwitterAuthentication)
            //{
            //    TwitterAuthenticationOptions options = new TwitterAuthenticationOptions
            //    {
            //        BackchannelHttpHandler = new WebRequestHandler()
            //        {
            //            Proxy = CreateProxy.GetInternetProxy(),
            //            UseProxy = Config.UseInternetProxy
            //        },
            //        ConsumerKey = Config.TwitterAuthenticationClientId,
            //        ConsumerSecret = Config.TwitterAuthenticationClientSecret,

            //        Provider = new TwitterAuthenticationProvider
            //        {
            //            OnAuthenticated = (context) =>
            //            {
            //                context.Identity.AddClaim(new System.Security.Claims.Claim("urn:twitter:access_token", context.AccessToken));
            //                context.Identity.AddClaim(new System.Security.Claims.Claim("urn:twitter:access_secret", context.AccessTokenSecret));
            //                return Task.FromResult(0);
            //            }
            //        },

            //        BackchannelCertificateValidator = new CertificateSubjectKeyIdentifierValidator(
            //            new string[] {
            //                "A5EF0B11CEC04103A34A659048B21CE0572D7D47",  // VeriSign Class 3 Secure Server CA - G2
            //                "0D445C165344C1827E1D20AB25F40163D8BE79A5",  // VeriSign Class 3 Secure Server CA - G3
            //                "7FD365A7C2DDECBBF03009F34339FA02AF333133",  // VeriSign Class 3 Public Primary Certification Authority - G5
            //                "39A55D933676616E73A761DFA16A7E59CDE66FAD",  // Symantec Class 3 Secure Server CA - G4
            //                "5168FF90AF0207753CCCD9656462A212B859723B",  // DigiCert SHA2 High Assurance Server C‎A
            //                "B13EC36903F8BF4701D498261A0802EF63642BC3" } // DigiCert High Assurance EV Root CA
            //                ),
            //    };

            //    // スコープを追加する。
            //    // ・・・

            //    // TwitterAuthenticationの有効化
            //    app.UseTwitterAuthentication(options);
            //}

            #endregion

            #endregion

            #endregion
        }

        /// <summary>
        /// 要求のたびに、セッションの絶対の上限を確かめ、過ぎていなければ SecurityStamp を確かめる（#568）。
        /// </summary>
        /// <param name="validateSecurityStamp">SecurityStamp の確かめ</param>
        /// <returns>OnValidateIdentity</returns>
        private static Func<CookieValidateIdentityContext, Task> ValidateSessionLifetime(
            Func<CookieValidateIdentityContext, Task> validateSecurityStamp)
        {
            return async context =>
            {
                bool written;

                if (SessionLifetime.IsExpired(context.Properties.Dictionary, context.Properties.IssuedUtc,
                    DateTimeOffset.UtcNow, Config.AuthCookieAbsoluteExpiresFromHours, out written))
                {
                    //  **上限を過ぎた。** 断り、Cookie を消す（サインインの画面へ送られる）。
                    Logging.MyOperationTrace(string.Format(
                        "The sign-in session of {0} reached the absolute lifetime.",
                        LogSanitizer.Sanitize(context.Identity?.Name ?? "", Const.LogDetailMaxLength)));

                    context.RejectIdentity();
                    context.OwinContext.Authentication.SignOut(context.Options.AuthenticationType);
                    return;
                }

                //  **セッションの記録を確かめる**（#579。`UserSessionProvider`）。
                //    **記録の無いチケット**（サインアウト・終える操作で消した後に写した Cookie、#579 の前に出したもの）**を断る。**
                string sessionId;
                string reason;
                if (!UserSessionProvider.Validate(context.Properties.Dictionary,
                    context.Identity?.GetUserId(),
                    context.Identity?.FindFirst(UserSessionProvider.SecurityStampClaimType)?.Value,
                    out sessionId, out reason))
                {
                    Logging.MyOperationTrace(string.Format(
                        "The sign-in session of {0} was refused: {1}.",
                        LogSanitizer.Sanitize(context.Identity?.Name ?? "", Const.LogDetailMaxLength), reason));

                    context.RejectIdentity();
                    context.OwinContext.Authentication.SignOut(context.Options.AuthenticationType);
                    return;
                }

                //  **サインアウトで消すために控える**（`OnResponseSignOut`）。
                context.OwinContext.Set<string>(UserSessionProvider.CurrentKey, sessionId);

                //  **時刻を持たないチケット**（#568 の前に出したもの）に書き込んだ時刻は、
                //    次の SecurityStamp の確かめの作り直し（いまのプロパティでサインインし直す）か、スライドの再発行で Cookie に入る。
                await validateSecurityStamp(context);
            };
        }

        /// <summary>Cookie の Secure（配備の強制に従う。#566）</summary>
        /// <returns>`Web.config` の `<httpCookies requireSSL="true">` なら Always、でなければ要求に合わせる</returns>
        private static CookieSecureOption CookieSecureOf()
        {
            return Config.CookieSecureRequired ? CookieSecureOption.Always : CookieSecureOption.SameAsRequest;
        }

        /// <summary>外部ログイン・2FA の途中の Cookie の設定（部品の拡張メソッドと同じ形に、名前と Secure を足す。#566）</summary>
        /// <param name="authenticationType">認証の種類（`DefaultAuthenticationTypes` の値）</param>
        /// <param name="expire">期限（null なら部品の既定）</param>
        /// <returns>CookieAuthenticationOptions</returns>
        /// <remarks>
        /// **部品（`Microsoft.AspNet.Identity.Owin` の `UseExternalSignInCookie`・`UseTwoFactorSignInCookie`・`UseTwoFactorRememberBrowserCookie`）は、
        /// 受け身（Passive）で、名前を `.AspNet.` ＋ 種類にした Cookie 認証を足す。** 同じ形にして、
        /// 名前に接頭辞（`CookieNamePrefix`・`__Host-`）を、Secure に配備の強制を掛ける。**パスは部品の既定の `/`**（`__Host-` の条件を満たす）。
        ///
        /// **SameSite は付けない**（部品と同じく属性なし。ブラウザは Lax として扱う。ASVS 5.0.0 3.3.2）。
        /// **外部ログインの戻りは、プロバイダからのトップレベルの GET**（Lax で送られる）で、2FA の途中は同じサイトの要求なので、
        /// Lax で足りる。**`None` にはしない**（別のサイトからの要求すべてに付く）。net10.0 版の同じ Cookie は、部品の既定の Lax。
        /// </remarks>
        private static CookieAuthenticationOptions PassiveCookieOptions(string authenticationType, TimeSpan? expire)
        {
            CookieAuthenticationOptions options = new CookieAuthenticationOptions
            {
                AuthenticationType = authenticationType,
                AuthenticationMode = AuthenticationMode.Passive,
                CookieName = Config.PrefixedCookieName(CookieAuthenticationDefaults.CookiePrefix + authenticationType),
                CookieSecure = StartupAuth.CookieSecureOf()
            };

            if (expire.HasValue)
            {
                options.ExpireTimeSpan = expire.Value;
            }

            return options;
        }

        /// <summary>Web API（WebApiConfig が登録したルート）への要求か</summary>
        /// <param name="request">IOwinRequest</param>
        /// <returns>Web API への要求なら true（Cookie 認証のログイン画面へのリダイレクトから外す）</returns>
        /// <remarks>
        /// /token などは、エラーを 400 / 401 の JSON で返す（#196）。
        /// 401 をログイン画面への 302 に書き換えられると、クライアントが読めなくなる。
        /// 対象を別の一覧で持つと、WebApiConfig にエンドポイントを足したときに書き漏れるので、
        /// Web API に登録済みのルートから判定する。
        /// </remarks>
        private static bool IsWebApiRequest(IOwinRequest request)
        {
            // ルートのテンプレートは、先頭の / を除いた形で登録されている（WebApiConfig）。
            string path = request.Path.HasValue ? request.Path.Value.Trim('/') : "";

            return path.Length != 0
                && StartupAuth.MatchesAnyRoute(path, GlobalConfiguration.Configuration.Routes);
        }

        /// <summary>パスが、いずれかのルートのテンプレートに当たるか</summary>
        /// <param name="path">先頭と末尾の / を除いたパス</param>
        /// <param name="routes">Web API のルート</param>
        /// <returns>当たれば true</returns>
        /// <remarks>
        /// - { を含まないテンプレート（token など）: パスと完全に一致するか
        /// - { を含むテンプレート（api/{controller}/... など）: { より前の固定部分で始まるか
        /// - 属性ルーティング（[Route]）: 個々のルートを束ねたルートとして登録されるので、その中を見る
        /// </remarks>
        private static bool MatchesAnyRoute(string path, IEnumerable<IHttpRoute> routes)
        {
            foreach (IHttpRoute route in routes)
            {
                IEnumerable<IHttpRoute> subRoutes = route as IEnumerable<IHttpRoute>;

                if (subRoutes != null)
                {
                    if (StartupAuth.MatchesAnyRoute(path, subRoutes))
                    {
                        return true;
                    }

                    continue;
                }

                string template = route.RouteTemplate;

                if (string.IsNullOrEmpty(template))
                {
                    continue;
                }

                int brace = template.IndexOf('{');

                if (brace < 0)
                {
                    if (string.Equals(path, template.Trim('/'), System.StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                else if (brace > 0
                    && path.StartsWith(template.Substring(0, brace), System.StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
    }
}