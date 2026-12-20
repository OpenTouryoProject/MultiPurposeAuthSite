//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：ApplicationUserManager
//* クラス日本語名  ：ユーザ情報の永続化管理クラス（テンプレート）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/04/24  西野 大介         新規
//*  2026/09/16  玄人 幸道         MobileApp（プッシュ通知）の2FAプロバイダを登録（#216）
//*  2026/10/01  玄人 幸道         メアドの一意を常に必須にした（#151 の段階 3）
//*  2026/11/02  玄人 幸道         更新の競合を失敗で返し、数えやスタンプの更新は読み直してやり直す（#316）
//*  2026/11/03  玄人 幸道         変更を当て直してやり直す UpdateWithRetryAsync を足した（#331）
//*  2026/11/04  玄人 幸道         外部ログイン・クレームの追加と外部ログインの解除も、後の更新が競合したらやり直す（#331。RT-294.23 の原因）
//*  2026/12/18  玄人 幸道         古い形のパスワードのハッシュを、照合に通ったときに今の形へ置き換える（#575）
//*  2026/12/19  玄人 幸道         利用者が決めるパスワードを、使わせないパスワード（よく使われる・文脈に固有の語）と照らして断る（#567）
//*  2026/12/19  玄人 幸道         確かめに通った 2FA のコードを使ったものとして記録し、もう一度使わせない（#585）
//*  2026/12/20  玄人 幸道         STS 専用モードでは、パスワードを外のストアで確かめる（#595）
//**********************************************************************************

using MultiPurposeAuthSite.Entity;
using MultiPurposeAuthSite.Password;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Notifications;
using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;
using MultiPurposeAuthSite.Util.Sts;

using Microsoft.Owin;
using Microsoft.Owin.Security.DataProtection;
using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;

using System;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;

/// <summary>MultiPurposeAuthSite.Manager</summary>
namespace MultiPurposeAuthSite.Manager
{
    /// <summary>
    /// ApplicationUserManager
    /// Configure the application user manager used in this application.
    /// UserManager is defined in ASP.NET Identity and is used by the application.
    /// このアプリケーションで使用されるアプリケーションのUserManagerを構成します。
    /// UserManagerはASP.NET Identityで定義されており、アプリケーションによって使用されます。
    /// 
    /// UserManager(TUser) クラス (Microsoft.AspNet.Identity)
    /// https://msdn.microsoft.com/ja-jp/library/dn468199.aspx
    /// 　Exposes user related api which will automatically save changes to the UserStore
    /// 　自動的に UserStore に変更を保存する api に関連するユーザーを公開する
    /// </summary>
    public class ApplicationUserManager : UserManager<ApplicationUser>
    {
        /// <summary>constructor</summary>
        /// <param name="store">IUserStore</param>
        public ApplicationUserManager(IUserStore<ApplicationUser> store) : base(store) { }

        #region 楽観排他（#316）

        /// <summary>UpdateAsync</summary>
        /// <param name="user">ApplicationUser</param>
        /// <returns>IdentityResult（競合したら失敗）</returns>
        public override async Task<IdentityResult> UpdateAsync(ApplicationUser user)
        {
            try
            {
                return await base.UpdateAsync(user);
            }
            catch (CmnUserStore.ConcurrencyException)
            {
                return IdentityResult.Failed(CmnUserStore.ConcurrencyFailureMessage);
            }
        }

        /// <summary>VerifyPasswordAsync</summary>
        /// <param name="store">IUserPasswordStore</param>
        /// <param name="user">ApplicationUser</param>
        /// <param name="password">パスワード</param>
        /// <returns>照合に通ったら true</returns>
        /// <remarks>
        /// **古い形（`$1$`・`$2$` など）のハッシュは、照合に通ったら今の形（PBKDF2）に置き換える**（#575。`CustomPasswordHasher`）。
        /// **ASP.NET Identity 2 の基底は `SuccessRehashNeeded` を成功として扱うだけで、置き換えない。**
        /// **パスワードは変わっていない**ので、ハッシュだけを置き換え（`ReplacePasswordHash`。変更日も SecurityStamp も変えない）、
        /// **渡された物に当てて 1 回だけ書く**（呼ぶ側（`ChangePasswordAsync` など）が、同じ物で続けて書くため。読み直した別の物に書くと、呼ぶ側が競合で失敗する）。
        /// **書けなくても照合は通す**（次の照合で置き換える）。
        /// **STS 専用モードでは、外のストアで確かめる**（影の行はハッシュを持たない。`ExternalUserDirectory.CheckPassword`。#595）。
        /// </remarks>
        protected override async Task<bool> VerifyPasswordAsync(
            IUserPasswordStore<ApplicationUser, string> store, ApplicationUser user, string password)
        {
            if (OnlySts.STSOnly_P)
            {
                return ExternalUserDirectory.CheckPassword(user, password);
            }

            string hashed = await store.GetPasswordHashAsync(user);
            PasswordVerificationResult result = this.PasswordHasher.VerifyHashedPassword(hashed, password);

            if (result == PasswordVerificationResult.SuccessRehashNeeded)
            {
                user.ReplacePasswordHash(this.PasswordHasher.HashPassword(password));
                await this.UpdateAsync(user);
            }

            return result != PasswordVerificationResult.Failed;
        }

        /// <summary>UpdatePassword</summary>
        /// <param name="passwordStore">IUserPasswordStore</param>
        /// <param name="user">ApplicationUser</param>
        /// <param name="newPassword">新しいパスワード</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>
        /// **使わせないパスワード（よく使われる・文脈に固有の語）を断る**（ASVS 5.0.0 6.2.4・6.2.11。#567。`PasswordDenyList`）。
        /// **利用者が決めるパスワードは、すべてここを通る**（作成・変更・追加・リセット。ASP.NET Identity 2 の基底）。
        /// **`PasswordValidator`（`IIdentityValidator&lt;string&gt;`）には利用者が渡らない**ので、文脈に固有の語（利用者名・メアド）を照らすためにここで照らす。
        /// 長さなどの規則（`PasswordValidator`）は、基底が先に確かめる（ここで断ると、長さの誤りより先に一覧の誤りが出るので、基底の後に照らす）。
        /// net10.0 版は `DenyListPasswordValidator`。
        /// </remarks>
        protected override async Task<IdentityResult> UpdatePassword(
            IUserPasswordStore<ApplicationUser, string> passwordStore, ApplicationUser user, string newPassword)
        {
            //  **基底の規則（長さなど）を先に確かめる**（基底は規則に通ってから、ハッシュを入れる）
            IdentityResult result = await this.PasswordValidator.ValidateAsync(newPassword);
            if (!result.Succeeded)
            {
                return result;
            }

            PasswordDenyList.Reason reason = PasswordDenyList.Check(newPassword, user.UserName, user.Email);
            if (reason != PasswordDenyList.Reason.None)
            {
                return IdentityResult.Failed(PasswordDenyList.DescriptionOf(reason));
            }

            return await base.UpdatePassword(passwordStore, user, newPassword);
        }

        /// <summary>AccessFailedAsync</summary>
        /// <param name="userId">利用者の Id</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>**競合で数えが消えると、ロックアウトに届きにくくなる**（`ANALYSIS-IdP.md` の E-14）。</remarks>
        public override Task<IdentityResult> AccessFailedAsync(string userId)
        {
            return this.RetryOnConflictAsync(() => base.AccessFailedAsync(userId));
        }

        /// <summary>ResetAccessFailedCountAsync</summary>
        /// <param name="userId">利用者の Id</param>
        /// <returns>IdentityResult</returns>
        public override Task<IdentityResult> ResetAccessFailedCountAsync(string userId)
        {
            return this.RetryOnConflictAsync(() => base.ResetAccessFailedCountAsync(userId));
        }

        /// <summary>UpdateSecurityStampAsync</summary>
        /// <param name="userId">利用者の Id</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>**結果を見ない呼び出しがあり、競合で更新が消えると、古いセッションが生き残る。**</remarks>
        public override Task<IdentityResult> UpdateSecurityStampAsync(string userId)
        {
            return this.RetryOnConflictAsync(() => base.UpdateSecurityStampAsync(userId));
        }

        /// <summary>SetTwoFactorEnabledAsync</summary>
        /// <param name="userId">利用者の Id</param>
        /// <param name="enabled">有効にするか</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>**結果を見ない呼び出しがある。**</remarks>
        public override Task<IdentityResult> SetTwoFactorEnabledAsync(string userId, bool enabled)
        {
            return this.RetryOnConflictAsync(() => base.SetTwoFactorEnabledAsync(userId, enabled));
        }

        /// <summary>VerifyTwoFactorTokenAsync</summary>
        /// <param name="userId">利用者の Id</param>
        /// <param name="twoFactorProvider">2FA の手段（プロバイダの名前）</param>
        /// <param name="token">コード</param>
        /// <returns>確かめに通り、初めて使うコードなら true</returns>
        /// <remarks>
        /// **確かめに通ったコードを、使ったものとして記録し、寿命の間にもう一度使わせない**（OWASP ASVS 5.0.0 6.5.1。#585。`TwoFactorCodeLedger`）。
        /// **以前は部品の既定のままで、使ったコードを寿命の間は何度でも受けていた。**
        /// 2FA のサインイン（すべての手段）（プッシュを含む）が、ここを通る。
        /// **使ったことのあるコードは、誤ったコードと同じに断る**（サインインの部品は、失敗として数える）。
        /// </remarks>
        public override async Task<bool> VerifyTwoFactorTokenAsync(string userId, string twoFactorProvider, string token)
        {
            if (!await base.VerifyTwoFactorTokenAsync(userId, twoFactorProvider, token))
            {
                return false;
            }

            return TwoFactorCodeLedger.TryUse(userId, twoFactorProvider, token, DateTime.Now);
        }

        /// <summary>AddLoginAsync</summary>
        /// <param name="userId">利用者の Id</param>
        /// <param name="login">外部ログイン</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>
        /// **基底は、外部ログインの行をその場で書いてから、利用者の行を更新する。**
        /// **後の更新だけが競合に負けると、行は書けているのに失敗が返り、ID 連携がエラー画面で終わっていた**（#331。`RT-294.23`）。
        /// **後の更新は中身を変えない**ので、**競合したら読み直して書き直す。**
        /// </remarks>
        public override async Task<IdentityResult> AddLoginAsync(string userId, UserLoginInfo login)
        {
            IdentityResult result = await base.AddLoginAsync(userId, login);

            return ApplicationUserManager.IsConflict(result)
                ? await this.RewriteRowAsync(userId, result)
                : result;
        }

        /// <summary>AddClaimAsync</summary>
        /// <param name="userId">利用者の Id</param>
        /// <param name="claim">クレーム</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>**`AddLoginAsync` と同じ**（クレームの行をその場で書いてから、利用者の行を更新する。#331）。</remarks>
        public override async Task<IdentityResult> AddClaimAsync(string userId, Claim claim)
        {
            IdentityResult result = await base.AddClaimAsync(userId, claim);

            return ApplicationUserManager.IsConflict(result)
                ? await this.RewriteRowAsync(userId, result)
                : result;
        }

        /// <summary>RemoveLoginAsync</summary>
        /// <param name="userId">利用者の Id</param>
        /// <param name="login">外部ログイン</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>
        /// **基底は、外部ログインの行を消してから、`SecurityStamp` を新しくして利用者の行を更新する。**
        /// **後の更新が競合に負けると、解除できているのに失敗が返り、スタンプも古いまま残る**（#331）。
        /// **競合したら、スタンプの更新をやり直す**（`UpdateSecurityStampAsync` は、読み直してやり直す）。
        /// </remarks>
        public override async Task<IdentityResult> RemoveLoginAsync(string userId, UserLoginInfo login)
        {
            IdentityResult result = await base.RemoveLoginAsync(userId, login);

            return ApplicationUserManager.IsConflict(result)
                ? await this.UpdateSecurityStampAsync(userId)
                : result;
        }

        /// <summary>利用者の行を読み直して、そのまま書き直す（子の行を書いた後の更新が競合したとき）</summary>
        /// <param name="userId">利用者の Id</param>
        /// <param name="failed">競合で失敗した結果（利用者が消えていたら、これを返す）</param>
        /// <returns>IdentityResult</returns>
        private async Task<IdentityResult> RewriteRowAsync(string userId, IdentityResult failed)
        {
            ApplicationUser user = await this.FindByIdAsync(userId);

            return (user == null)
                ? failed
                : await this.UpdateWithRetryAsync(user, x => { });
        }

        /// <summary>競合で失敗したか</summary>
        /// <param name="result">IdentityResult</param>
        /// <returns>競合なら true</returns>
        private static bool IsConflict(IdentityResult result)
        {
            return result.Errors.Contains(CmnUserStore.ConcurrencyFailureMessage);
        }

        /// <summary>変更を当てて書き、競合したら読み直して当て直す（#331）</summary>
        /// <param name="user">ApplicationUser（1 回目は、この物に当てる）</param>
        /// <param name="change">変更（**読み直すたびに当て直す**ので、前の値から計算しない）</param>
        /// <returns>IdentityResult</returns>
        /// <remarks>
        /// **`change` には、この要求で変える項目だけを書く。** 読み直した行に当て直すので、**ほかの項目は新しい値のまま残る。**
        /// 端末からの要求（`/SetDeviceToken`）と、画面からの更新（利用者名・メアド・非構造化データなど）が使う。
        /// **同じ項目を同時に変えたときは、後から書いた方が残る。**
        /// </remarks>
        public Task<IdentityResult> UpdateWithRetryAsync(ApplicationUser user, Action<ApplicationUser> change)
        {
            bool first = true;

            return this.RetryOnConflictAsync(async () =>
            {
                ApplicationUser target = user;

                if (!first)
                {
                    //  **2 回目からは、読み直した物に当てる。** 消えていたら、そのまま失敗させる。
                    target = await this.FindByIdAsync(user.Id) ?? user;
                }

                first = false;
                change(target);
                return await this.UpdateAsync(target);
            });
        }

        /// <summary>競合したら、やり直す（基底の操作は、Id で読み直すところから始まる）</summary>
        /// <param name="operation">操作</param>
        /// <returns>IdentityResult</returns>
        private async Task<IdentityResult> RetryOnConflictAsync(Func<Task<IdentityResult>> operation)
        {
            IdentityResult result = null;

            for (int i = 0; i < CmnUserStore.ConcurrencyRetryCount; i++)
            {
                if (0 < i)
                {
                    await Task.Delay(CmnUserStore.ConcurrencyRetryDelayMilliseconds());
                }

                result = await operation();

                if (!result.Errors.Contains(CmnUserStore.ConcurrencyFailureMessage))
                {
                    return result;
                }
            }

            return result;
        }

        #endregion

        /// <summary>Create</summary>
        /// <param name="options">options</param>
        /// <param name="context">context</param>
        /// <returns>ApplicationUserManager</returns>
        /// <remarks>
        /// ApplicationSignInManagerのOwinContext生成で利用されるdelegate
        /// </remarks>
        public static ApplicationUserManager Create(
            IdentityFactoryOptions<ApplicationUserManager> options, IOwinContext context)
        {
            // EntityFrameworkの場合
            // var manager = new ApplicationUserManager(
            //     new UserStore<ApplicationUser>(context.Get<ApplicationDbContext>()));

            // EntityFrameworkでない場合
            ApplicationUserManager manager = new ApplicationUserManager(new UserStore());

            #region ユーザ名検証

            // Configure validation logic for usernames
            // ユーザ名のための検証ロジックを設定（メアド）
            manager.UserValidator = new UserValidator<ApplicationUser>(manager)
            {
                AllowOnlyAlphanumericUserNames = Config.AllowOnlyAlphanumericUserNames,

                // **メアドは常に一意**（#151 の段階 3）。
                //   **利用者名とメアドの両方でサインインできる**ので、
                //   **メアドが一意でないと FindByEmailAsync が成り立たない。**
                //   以前は RequireUniqueEmail の設定で切り替えていた（その設定は落とした）。
                RequireUniqueEmail = true
            };

            #endregion
            
            #region パスワード検証

            // Configure validation logic for passwords
            // パスワードの検証ロジックを設定
            manager.PasswordValidator = new PasswordValidator
            {
                // 初期設定
                //    RequiredLength = 6,
                //    RequireNonLetterOrDigit = true,
                //    RequireDigit = true,
                //    RequireLowercase = true,
                //    RequireUppercase = true,
                
                RequiredLength = Config.RequiredLength,
                RequireNonLetterOrDigit = Config.RequireNonLetterOrDigit,
                RequireDigit = Config.RequireDigit,
                RequireLowercase = Config.RequireLowercase,
                RequireUppercase = Config.RequireUppercase
            };

            #endregion

            #region ユーザ ロックアウト

            // Configure user lockout defaults
            // ユーザ ロックアウトの既定値を設定

            // 初期設定
            // 5 回入力ミスすると、5分ロックアウトされる。
            //manager.UserLockoutEnabledByDefault = true;
            //manager.DefaultAccountLockoutTimeSpan = TimeSpan.FromMinutes(5);
            //manager.MaxFailedAccessAttemptsBeforeLockout = 5;

            manager.UserLockoutEnabledByDefault = Config.UserLockoutEnabledByDefault;
            manager.DefaultAccountLockoutTimeSpan = Config.DefaultAccountLockoutTimeSpanFromSeconds;
            manager.MaxFailedAccessAttemptsBeforeLockout = Config.MaxFailedAccessAttemptsBeforeLockout;

            #endregion

            #region  2FAプロバイダ

            // Register two factor authentication providers.
            // This application uses Phone and Emails as a step of receiving a code for verifying the user

            // 2FAプロバイダを登録する。
            // このアプリケーションは、ユーザ検証のためのコードを受信するステップとして、電話や電子メールを使用する。

            // You can write your own provider and plug it in here.
            // 独自のプロバイダを書いてここでプラグインできる。

            #region SmsService

            manager.RegisterTwoFactorProvider(Resources.ApplicationUserManager.PhoneCode, new PhoneNumberTokenProvider<ApplicationUser>
            {
                MessageFormat = Resources.ApplicationUserManager.PhoneCode_msg
            });

            manager.SmsService = new SmsService();

            #endregion

            #region EmailService

            manager.RegisterTwoFactorProvider(Resources.ApplicationUserManager.EmailCode, new EmailTokenProvider<ApplicationUser>
            {
                Subject = Resources.ApplicationUserManager.EmailCode_sub,
                BodyFormat = Resources.ApplicationUserManager.EmailCode_body
            });

            manager.EmailService = new EmailService();

            #endregion

            #region MobileApp（プッシュ通知の 2FA。#216）

            // **端末を登録している利用者にだけ、選択肢として出る**
            //   （MobileAppTokenProvider.IsValidProviderForUserAsync が DeviceToken を見る）。
            // コードの生成と検証は、メール / SMS と同じ仕組みに任せ、送り先だけを変える。
            manager.RegisterTwoFactorProvider(
                MobileAppTokenProvider.ProviderName, new MobileAppTokenProvider());

            #endregion

            #endregion

            #region 暗号化プロバイダ

            // [めも]ASP.NET Identity 2.0.0 カスタマイズ – CAT EARS
            // http://www.cat-ears.net/?p=31697
            // - PasswordHasherの入れ替え
            manager.PasswordHasher = new CustomPasswordHasher();

            // DataProtectionProvider取得または設定します。
            // 静的データやデータ ストリームを非同期的に暗号化および復号化できる暗号化プロバイダー
            IDataProtectionProvider dataProtectionProvider = options.DataProtectionProvider;
            
            // ASP.NET Identityを使ったメール認証でのtokenの有効期限の変更方法 -tonkunの備忘録
            // http://tonkun-no.hatenablog.com/entry/2016/09/15/212145
            if (dataProtectionProvider != null)
            {
                manager.UserTokenProvider =
                    new DataProtectorTokenProvider<ApplicationUser>(dataProtectionProvider.Create("ASP.NET Identity"))
                    {
                        TokenLifespan = Config.EmailConfirmationTokenLifespanFromHours,
                    };
            }

            #endregion

            return manager;
        }
    }
}