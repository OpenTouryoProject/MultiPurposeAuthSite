//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：Startup
//* クラス日本語名  ：Startup
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2018/11/30  西野 大介         新規
//*  2020/02/28  西野 大介         プッシュ通知、CIBA対応実施
//*  2020/07/29  西野 大介         SecurityStamp対応
//*  2020/12/18  西野 大介         Device AuthZ対応実施
//*  2026/09/16  玄人 幸道         2FAのプッシュ承認（/2fa_result）のルートを追加（#213）
//*  2026/09/17  玄人 幸道         開発向けの設定が残っていないかを起動時に確かめる（#219）
//*  2026/09/19  玄人 幸道         認証クッキーの設定を、実際に使うスキームへ移す（#223）
//*  2026/09/27  玄人 幸道         /end_session（RP-Initiated Logout）のルートを追加（#232）
//*  2026/09/30  玄人 幸道         Google の email_verified をクレームに写す（#140 の段階 1）
//*  2026/09/30  玄人 幸道         AuthCookieName で認証 Cookie の名前を変えられるようにした（#250 の段階 4）
//*  2026/09/30  玄人 幸道         Facebook / Twitter の外部ログインの登録を削除（#249）
//*  2026/09/30  玄人 幸道         DataProtection の鍵の置き場を設定できるようにした（#251）
//*  2026/10/01  玄人 幸道         TempData の Cookie にも接頭辞を付ける（#255）
//*  2026/10/01  玄人 幸道         メアドの一意を常に必須にした（#151 の段階 3）
//*  2026/10/04  玄人 幸道         CORSをエンドポイント単位にした（#265）
//*  2026/10/04  玄人 幸道         CORSの許可オリジンを要求ごとに判定（#266）
//*  2026/10/06  玄人 幸道         セッションの置き場を設定で選べるようにした（#256）
//*  2026/10/07  玄人 幸道         Open棟梁 MVC_Coreに倣い、配備で切り替える形に整理（#279）。
//*                                転送ヘッダの取り込み、HTTPSリダイレクト、Cookieの
//*                                Secure属性を設定で切り替え、CookiePolicyをDIに一本化。
//*  2026/10/08  玄人 幸道         AntiForgery の Cookie にも接頭辞を掛ける（#282）
//*  2026/10/08  玄人 幸道         AuthCookieName が空のときも接頭辞を掛ける（#283）
//*  2026/10/16  玄人 幸道         口ごとのレート制限を入口に掛ける（#305 の段階 3）
//*  2026/10/18  玄人 幸道         動的クライアント登録の経路を追加（#307 の段階 1）
//*  2026/10/21  玄人 幸道         起動のときに jwks_uri を温める（#309 の段階 2）
//*  2026/10/26  玄人 幸道         外部ログインの戻りの失敗を OPERATION に記録する（#294）
//*  2026/10/27  玄人 幸道         利用者名の文字の制限を AllowOnlyAlphanumericUserNames に合わせた（#294）
//*  2026/11/03  玄人 幸道         読めないフォームを 400 で断る（#331）
//*  2026/11/06  玄人 幸道         /jwkcerts・/par・/ros のルートを、Config のパスで張る（OpenTouryo#666。#339）
//*  2026/11/11  玄人 幸道         同意画面の送信の口（<認可の口>/consent）のルートを追加（#359）
//*  2026/11/18  玄人 幸道         外部ログイン（Microsoft アカウント・Google）のプロキシの組を、設定（ProxyForExternalLogin）で選ぶようにした（#406。以前は設定を見ず OS の既定）
//*  2026/11/18  玄人 幸道         設定を読み込んだ直後に Helper を初期化し、共有の HttpClient（ID 連携のプロキシの組）を最初の要求から使うようにした（#406）
//*  2026/11/24  玄人 幸道         テスト用の資源の経路を足した（#425）
//*  2026/12/05  玄人 幸道         画面の応答に、枠への埋め込みを防ぐヘッダを付けるフィルタを足した（#475）
//*  2026/12/16  玄人 幸道         起動のときに、JWK の alg と違う alg ではその JWK で検証しないようにした（MatchJwkAlg。#571）
//*  2026/12/17  玄人 幸道         Secure の強制を既定にし、強制する配備では枠組みが名前を決める Cookie にも __Host- を付けて Path を / にした（ASVS 5.0.0 3.3.1・3.3.3。#566）
//*  2026/12/17  玄人 幸道         すべての応答に、ブラウザ向けのセキュリティ ヘッダを付けるミドルウェアを足し、UseHsts をやめた（SecurityHeaders。#565）
//*  2026/12/18  玄人 幸道         認証 Cookie の確かめで、サインインのセッションの絶対の上限を確かめるようにした（AuthCookieAbsoluteExpiresFromHours。OWASP ASVS 5.0.0 7.3.2。#568）
//*  2026/12/19  玄人 幸道         使わせないパスワード（よく使われる・文脈に固有の語）を断る DenyListPasswordValidator を足した（#567）
//*  2026/12/19  玄人 幸道         サインインの画面の POST を、送信元ごとの別の上限で数える（RateLimitSignInPerIpPermits。#569）
//*  2026/12/19  玄人 幸道         2FA を求める利用者を、2FA を有効にするまで 2FA の設定へ送るフィルタを足した（TwoFactorEnrollmentFilter。#569）
//*  2026/12/19  玄人 幸道         認証アプリのコードを前後 1 刻みだけで受けるプロバイダに差し替えた（#585）
//*  2026/12/20  玄人 幸道         STS 専用モードの外のストアの実装を、起動の時に作って確かめる（#595）
//*  2026/12/21  玄人 幸道         サインインしたセッションを記録し、記録の無いチケットを断り、サインアウトでその端末の記録だけを消すようにした（#579）
//*  2027/01/01  玄人 幸道         外部ログインの handler を CommonLibrary（OutboundCertificateRevocation）で作り、相手の証明書の失効を設定で確かめる（#618）
//*  2027/01/02  玄人 幸道         例外を操作ログに書くとき、ToString()（複数行）ではなく Logging.ExceptionSummary（1 行）で書く（操作ログは行を 1 行に保つ。#657）
//*  2027/01/02  玄人 幸道         ロールが足りずに断った要求を、操作ログに残した（OnRedirectToAccessDenied。#654）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Password;
using MultiPurposeAuthSite.Notifications;
using MultiPurposeAuthSite.Util.IdP;   // SecurityHeaders（#565）
using MultiPurposeAuthSite.Util.Sts;
using Sts = MultiPurposeAuthSite.Extensions.Sts;   // RateLimitProvider（#305 の段階 3）

using System;
using System.Security.Claims;
using System.IO;
using System.Threading.Tasks;
using System.Net;   // IPAddress（#279）

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpsPolicy;
using Microsoft.AspNetCore.CookiePolicy;
using Microsoft.AspNetCore.Antiforgery;   // AntiforgeryOptions（#282）
using Microsoft.AspNetCore.HttpOverrides;   // 転送ヘッダ（#279）
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Caching.Memory;

//using Microsoft.AspNetCore.Mvc.Cors.Internal;
using Microsoft.AspNetCore.Mvc; // CookieTempDataProviderOptions（#255）

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Framework.StdMigration;
using Touryo.Infrastructure.Framework.Util;
using Touryo.Infrastructure.Public.Util;
using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// Startup
    /// ミドルウェア /サービス / フレームワークを
    /// Startupクラスのメソッドで注入することにより、活用できるようになる。
    /// </summary>
    public class Startup
    {
    	#region mem & prop & constructor

        /// <summary>Configuration</summary>
        public IConfiguration Configuration { get; }
        
        /// <summary>constructor</summary>
        /// <param name="configuration">IConfiguration</param>
        public Startup(IConfiguration configuration)
        {
            Configuration = configuration;

            // ライブラリにも設定
            GetConfigParameter.InitConfiguration(configuration);

            //  **共有の HttpClient を、ここで作っておく**（`Helper` の初期化。#406）。
            //    **ID 連携は `Helper` を通らない**ので、以前は、起動のときに裏で動く `JwksUriWarmUp` が `Helper` に触れるまで、
            //    **起動の直後の HttpClient（OS の既定のプロキシ・クライアント証明書なし）で上流へ送りえた。**
            //    **ここで作れば、最初の要求から設定のプロキシの組（`ProxyForIdFederation`）・上限（#375）を使う。**
            //    **作れなくても起動は止めない**（以前どおり、起動の直後の HttpClient で続く）。
            try
            {
                MultiPurposeAuthSite.Util.Sts.Helper.GetInstance();
            }
            catch (Exception ex)
            {
                MultiPurposeAuthSite.Log.Logging.MyOperationTrace(string.Format(
                    "The shared HttpClient could not be initialized at startup. ({0})", ex.GetType().Name));
            }
            // Dockerで埋め込まれたリソースを使用する場合、
            // 以下のコメントアウトを解除し、appsettings.jsonのappSettings sectionに、
            // "Azure": "既定の名前空間" を指定し、設定ファイルを埋め込まれたリソースに変更する。
            //Touryo.Infrastructure.Business.Dao.MyBaseDao.UseEmbeddedResource = true;
        }

        #endregion
        
        #region Configure & ConfigureServices
        
        /// <summary>
        /// This method gets called by the runtime.
        /// Use this method to configure the HTTP request pipeline.
        /// </summary>
        public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
        {            
            // **JWK の alg と違う alg では、その JWK で検証しない**（Open棟梁 の JwsFactory.MatchJwkAlg。RFC 8725 §3.1。#571）。
            //   プロセス全体に効く。どの口に効くかは SigningKeys.UseOneAlgPerJwk の remarks。
            SigningKeys.UseOneAlgPerJwk();

            // **開発向けの設定が残っていないかを確かめる**（#219。13_CONFIGURATION.md 11 節）。
            //   起動は止めない。警告を OPERATION ログに出すだけ。
            ProductionCheck.WarnIfRisky();

            // **STS 専用モードの外のストアの実装（ExternalUserDirectoryType）を、ここで作る**（#595）。
            //   **読めない型なら、起動を止める**（最初のサインインまで誤りに気付かない、を避ける）。
            ExternalUserDirectory.Validate();

            // **登録済みの jwks_uri を、背景で温める**（#309 の段階 2）。
            //   **クライアント認証はキャッシュを読むだけ**（段階 1）なので、
            //   **起こし直した直後は、最初の 1 本が断られる。**
            //
            //   **こちらは要求を受ける前に走る**ので、ほぼ間に合う
            //   （**net48 は最初の要求が来てから走る** — Global.asax のコメント）。
            //
            //   **待たない。** **失敗しても起動を止めない**（理由はログに残す）。
            Extensions.Sts.JwksUriWarmUp.StartInBackground();

            #region 転送ヘッダの取り込み（#279。上流 #549）

            //  **リバース プロキシで TLS を終端すると、アプリから見た接続は HTTP になる。**
            //    利用者のブラウザは HTTPS で繋いでいるのに `Request.IsHttps` は false のままで、
            //    **Cookie に Secure 属性が付かず、組み立てる絶対 URL も http になる**
            //    （SAML の ACS URL や、OIDC の `redirect_uri` の照合に効く）。
            //
            //  **必ずパイプラインの先頭に置く。**
            //    後ろに置くと、それより前のミドルウェア（`UseHttpsRedirection` など）が
            //    **取り込み前のスキームを見てしまう。**
            //
            //  **既定は off**（`Config.UseForwardedHeaders`）。
            if (Config.UseForwardedHeaders)
            {
                ForwardedHeadersOptions forwardedHeadersOptions = new ForwardedHeadersOptions()
                {
                    ForwardedHeaders =
                        ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedFor
                };

                // **既定ではループバックからの転送しか信用しない。**
                //   コンテナや Kubernetes では前段が別アドレスになるため、
                //   **指定しないとヘッダが黙って捨てられ、何も起きない。**
                forwardedHeadersOptions.KnownIPNetworks.Clear();
                forwardedHeadersOptions.KnownProxies.Clear();

                string knownProxies = Config.ForwardedHeadersKnownProxies;

                if (!string.IsNullOrEmpty(knownProxies))
                {
                    foreach (string ip in knownProxies.Split(','))
                    {
                        string trimmed = ip.Trim();

                        if (!string.IsNullOrEmpty(trimmed))
                        {
                            forwardedHeadersOptions.KnownProxies.Add(IPAddress.Parse(trimmed));
                        }
                    }
                }
                else
                {
                    // **前段を特定できない場合（コンテナ等）は、範囲の制限を外したまま使う。**
                    //   **アプリが前段を経由せず直接叩ける状態では使わないこと。**
                    //   クライアントが `X-Forwarded-Proto` を詐称でき、
                    //   **HTTP で来ているのに HTTPS だと判断させられる。**
                }

                app.UseForwardedHeaders(forwardedHeadersOptions);
            }

            #endregion

            #region ブラウザ向けのセキュリティ ヘッダ（#565）

            //  **すべての応答に付ける**（`SecurityHeaders`。HSTS・CSP・nosniff・Referrer-Policy・X-Frame-Options）。
            //    **転送ヘッダの取り込みの後に置く**（https かを、取り込んだスキームで決める）。
            //    **エラー画面・静的ファイルより前に置き、応答を書き始めるとき（`OnStarting`）に付ける**ので、後ろのミドルウェアの応答すべてに付く。
            //    **枠に入れてよい画面（form_post の応答）は、`FrameOptionsFilter` が応答の印を付ける。**
            app.Use(async (context, next) =>
            {
                context.Response.OnStarting(() =>
                {
                    IHeaderDictionary headers = context.Response.Headers;

                    SecurityHeaders.Apply(
                        name => headers[name],
                        (name, value) => headers[name] = value,
                        name => headers.Remove(name),
                        context.Request.IsHttps,
                        context.Request.Host.Host,
                        context.Items.ContainsKey(SecurityHeaders.FramableItemKey));

                    return Task.CompletedTask;
                });

                await next();
            });

            #endregion

            if (env.IsDevelopment())
            {
                app.UseDeveloperExceptionPage();
            }
            else
            {
                app.UseExceptionHandler("/Home/Error");

                //  **HSTS は、上のミドルウェア（`SecurityHeaders`）が付ける**（#565）。
                //    **以前は `UseHsts()`（既定の 30 日・開発環境では付けない）だった**（OWASP ASVS 5.0.0 3.4.1 は 1 年以上を求める）。
            }

            //  **HTTPS へのリダイレクト**（#279。上流 #541）。
            //    **以前はコメントアウトで置いてあった**ので、
            //    **本番で有効にするにはソースを書き換えることになっていた。**
            //
            //    **既定は off**（`Config.UseHttpsRedirection`）。
            //    **on にするだけでは足りない。リダイレクト先のポートも要る。**
            //    決められないと、ミドルウェアは警告を出すだけで素通りする（見落としやすい）。
            //
            //      warn: ...HttpsRedirectionMiddleware[3]
            //            Failed to determine the https port for redirect.
            //
            //    ポートは次のいずれかで決まる。
            //      ・https の URL を Kestrel にバインドする（`--urls` に https://… を含める）
            //      ・環境変数 `ASPNETCORE_HTTPS_PORT=443`（**単数**）
            //      ・環境変数 `HTTPS_PORT=443`
            //
            //    **`ASPNETCORE_HTTPS_PORTS`（複数）では決まらない。** 紛らわしいので注意。
            if (Config.UseHttpsRedirection)
            {
                app.UseHttpsRedirection();
            }

            //  **読めないフォームは、要求の誤りとして断る**（#331）。
            //    **ASP.NET Core は、NUL 文字を含む値や、上限（`FormOptions`）を超えるフォームを、**
            //    **`InvalidDataException` で断る。** 受けないと 500 になる（net48 版は読める）。
            //    **フォームの読み取りは要求に残る**ので、後の読み取りは読み直さない。
            app.Use(async (context, next) =>
            {
                if (context.Request.HasFormContentType)
                {
                    try
                    {
                        await context.Request.ReadFormAsync();
                    }
                    catch (InvalidDataException)
                    {
                        context.Response.StatusCode = (int)HttpStatusCode.BadRequest;

                        if (RateLimitProvider.IsLimitedPath(context.Request.Path.Value))
                        {
                            //  **OAuth2 の口は、`invalid_request` で返す**（RFC 6749 §5.2）。
                            context.Response.Headers["Cache-Control"] = "no-store";
                            context.Response.ContentType = "application/json;charset=UTF-8";
                            await context.Response.WriteAsync(
                                "{\"error\":\"invalid_request\",\"error_description\":\"invalid form.\"}");
                        }

                        return;
                    }
                }

                await next();
            });

            // **口ごとのレート制限**（#305 の段階 3）。
            // （**net48 版は `Global.asax` の `BeginRequest` から同じものを呼ぶ**。
            //   **組み込みのレート制限ミドルウェアを使うと、両アプリで振る舞いが分かれる**）。
            app.Use(async (context, next) =>
            {
                string path = context.Request.Path.Value;

                // 0. **サインインの画面の POST は、送信元ごとに別の上限で数える**（#569。OWASP ASVS 5.0.0 6.3.1）。
                //    口ごとの制限（下）とは別のバケツで、`RateLimitSignInPerIpPermits` が 0 なら数えない。
                int? signInRetryAfter = RateLimitProvider.CheckSignIn(path, context.Request.Method,
                    (context.Connection.RemoteIpAddress == null)
                        ? "" : context.Connection.RemoteIpAddress.ToString());

                if (signInRetryAfter.HasValue)
                {
                    //  **429 ＋ `Retry-After`**（RFC 6585 §4）。**本体は返さない**（口ごとの制限と同じ）。
                    context.Response.StatusCode = 429;
                    context.Response.Headers[Const.HeaderRetryAfter] = signInRetryAfter.Value.ToString();

                    return;
                }

                // 1. 判定対象外のスキップ（アーリーリターン）
                // 機能がオフ、対象外のパスのリクエストの場合
                if (!RateLimitProvider.Enabled
                    || !RateLimitProvider.IsLimitedPath(path))
                {
                    await next();
                    return;
                }

                // 2. client_idの抽出（RFC 6749 §2.3.1）に則った優先順位で
                // 優先度 1: Authorization ヘッダー（Basic 認証）から取得
                // **`ReadFormAsync` の結果は要求に残る**ので、後のモデル バインドは読み直さない。
                string clientId = RateLimitProvider.ClientIdFromAuthorizationHeader(
                    context.Request.Headers[Const.HeaderAuthorization]);

                if (string.IsNullOrEmpty(clientId))
                {
                    if ((context.Request.ContentType ?? "").StartsWith(
                        "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
                    {
                        // 優先度 2: フォームデータ（client_secret_post 等）から取得
                        clientId = (await context.Request.ReadFormAsync())[OAuth2AndOIDCConst.client_id];
                    }
                    else
                    {
                        // 優先度 3: クエリ文字列から取得
                        clientId = context.Request.Query[OAuth2AndOIDCConst.client_id];
                    }
                }

                // 3. レート制限チェックの実行（パス、client_id、IPアドレス）
                int? retryAfter = RateLimitProvider.Check(path, clientId,
                    (context.Connection.RemoteIpAddress == null)
                        ? "" : context.Connection.RemoteIpAddress.ToString());

                // 4. 制限超過時のレスポンス処理（429 応答）
                if (retryAfter.HasValue)
                {
                    //  **429 ＋ `Retry-After`**（RFC 6585 §4）。**本体は返さない。**
                    context.Response.StatusCode = 429;
                    context.Response.Headers[Const.HeaderRetryAfter] = retryAfter.Value.ToString();

                    return;
                }

                await next();
            });

            // HttpContextのマイグレーション用
            app._UseHttpContextAccessor();

            // /wwwroot（既定の）の
            // 静的ファイルをパイプラインに追加
            app.UseStaticFiles();

            // Cookieを使用する。
            //  **引数を渡さない**（#279。上流 #541）。
            //    **引数を渡すと、`ConfigureServices` の
            //    `services.Configure<CookiePolicyOptions>` が使われなくなる。**
            //    以前は両方に書いてあり、**DI 側は効いていなかった。**
            //    **設定は `ConfigureServices` 側に一本化してある。**
            app.UseCookiePolicy();

            // Sessionを使用する。
            app.UseSession(new SessionOptions()
            {
                IdleTimeout = TimeSpan.FromMinutes(30), // ここで調整
                IOTimeout = TimeSpan.FromSeconds(30),
                Cookie = new CookieBuilder()
                {
                    // **Expiration は書かない**（#279。上流 #541）。
                    //   **セッション Cookie は有効期限を持たない**（ブラウザを閉じると消える）
                    //   ため、指定しても無視される。
                    //   **持続時間を変えたいなら、上の `IdleTimeout` を使う。**
                    HttpOnly = true,
                    // **接頭辞を掛ける**（#255。同じホストに 2 つ立てたときに分けるため）
                    Name = Config.PrefixedCookieName(
                        GetConfigParameter.GetAnyConfigValue("sessionState:SessionCookieName")),
                    Path = "/",
                    SameSite = SameSiteMode.Strict,
                    SecurePolicy = CookieSecurePolicy.SameAsRequest
                }
            });

            // Routing
            app.UseRouting();

            // Identity
            app.UseAuthentication();
            app.UseAuthorization();
            
            // **CORS**（#265）。**既定のポリシーは置かない。**
            //   **口ごとに属性で選ぶ**（`[EnableCors("...")]` / `[DisableCors]`）。
            //   以前はここにインラインで全開のポリシーを書いていたため、
            //   **`/token` `/revoke` `/introspect` まで任意オリジンから叩けた。**
            //
            //   **位置は変えていない**（認証・認可の後ろ）。
            //   プリフライト（`OPTIONS`）が 204 で返ることは実測済みで、
            //   **動いているものを動かさない。**
            app.UseCors();
            
            app.UseEndpoints(endpoints =>
            {
                #region AuthZ(N)Server

                #region Initial Request
                endpoints.MapControllerRoute(
                   name: "Saml2Request",
                   pattern: Config.Saml2RequestEndpoint.Substring(1), // 先頭の[/]を削除,
                   defaults: new { controller = "Account", action = "Saml2Request" });

                endpoints.MapControllerRoute(
                   name: "OAuth2Authorize",
                   pattern: Config.OAuth2AuthorizeEndpoint.Substring(1), // 先頭の[/]を削除,
                   defaults: new { controller = "Account", action = "OAuth2Authorize" });

                // **同意画面の送信の口**（#359）。**認可の口の POST は、RP からの POST の認可要求に明け渡した**（OIDC Core 1.0 §3.1.2.1）
                endpoints.MapControllerRoute(
                   name: "OAuth2AuthorizeConsent",
                   pattern: Config.OAuth2AuthorizeEndpoint.Substring(1) + "/consent",
                   defaults: new { controller = "Account", action = "OAuth2AuthorizeConsent" });

                // **RP からのログアウト**（RP-Initiated Logout 1.0。#232）
                endpoints.MapControllerRoute(
                   name: "EndSession",
                   pattern: Config.OAuth2EndSessionEndpoint.Substring(1), // 先頭の[/]を削除,
                   defaults: new { controller = "Account", action = "EndSession" });
                #endregion

                #region WebAPI Endpoint

                endpoints.MapControllerRoute(
                    name: "OAuth2Token",
                    pattern: Config.OAuth2TokenEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "OAuth2Token" });

                endpoints.MapControllerRoute(
                    name: "GetUserClaims",
                    pattern: Config.OAuth2UserInfoEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "GetUserClaims" });

                endpoints.MapControllerRoute(
                    name: "RevokeToken",
                    pattern: Config.OAuth2RevokeTokenEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "RevokeToken" });

                endpoints.MapControllerRoute(
                    name: "IntrospectToken",
                    pattern: Config.OAuth2IntrospectTokenEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "IntrospectToken" });

                endpoints.MapControllerRoute(
                    name: "JwksUri",
                    pattern: Config.JwkSetUri.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "JwksUri" });

                endpoints.MapControllerRoute(
                    name: "PushedAuthorizationRequest",
                    pattern: Config.AuthRequestPushUri.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "PushedAuthorizationRequest" });

                endpoints.MapControllerRoute(
                    name: "RequestObjectUri",
                    pattern: Config.RequestObjectRegUri.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "RequestObjectUri" });

                #endregion

                #region Back Channel

                #region Device AuthZ

                endpoints.MapControllerRoute(
                    name: "DeviceAuthZAuthorize",
                    pattern: Config.DeviceAuthZAuthorizeEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "DeviceAuthZAuthorize" });

                endpoints.MapControllerRoute(
                    name: "DeviceAuthZVerify",
                    pattern: Config.DeviceAuthZVerifyEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "Account", action = "DeviceAuthZVerify" });

                #endregion

                #region CIBA FAPI2

                endpoints.MapControllerRoute(
                    name: "CibaAuthorize",
                    pattern: Config.CibaAuthorizeEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "CibaAuthorize" });

                endpoints.MapControllerRoute(
                    name: "CibaPushResult",
                    pattern: Config.CibaPushResultEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "CibaPushResult" });

                #endregion

                #endregion

                #region Push Notification

                endpoints.MapControllerRoute(
                    name: "SetDeviceToken",
                    pattern: Config.SetDeviceTokenWebAPI.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "SetDeviceToken" });

                endpoints.MapControllerRoute(
                    name: "TwoFactorPushResult",
                    pattern: Config.TwoFactorPushResultEndpoint.Substring(1), // 先頭の[/]を削除,
                    defaults: new { controller = "OAuth2Endpoint", action = "TwoFactorPushResult" });

                #endregion

                #endregion

                #region ResourceServer
                // **テスト用の口は、閉じられるようにする**（#219）。
                if (!Config.IsLockedDownTestEndpoints)
                {
                    endpoints.MapControllerRoute(
                        name: "TestHybridFlow",
                        pattern: Config.TestHybridFlowWebAPI.Substring(1), // 先頭の[/]を削除,
                        defaults: new { controller = "OAuth2ResourceServer", action = "TestHybridFlow" });

                    // **テスト用の資源**（openid を求めない。適合性テスト・E2E 用。#425）。
                    endpoints.MapControllerRoute(
                        name: "TestResource",
                        pattern: Config.TestResourceWebAPI.Substring(1), // 先頭の[/]を削除,
                        defaults: new { controller = "OAuth2ResourceServer", action = "TestResource" });
                }

                // **動的クライアント登録**（RFC 7591。#307 の段階 1）。
                //   **開けた配備にだけ、口を張る。** **閉じている配備では 404 になる**
                //   （`IsLockedDownTestEndpoints` とは別のキーである。**これは本番で使う口**）。
                if (Config.EnableDynamicClientRegistration)
                {
                    endpoints.MapControllerRoute(
                        name: "ClientRegistration",
                        pattern: Config.DcrRegistrationEndpoint.Substring(1), // 先頭の[/]を削除,
                        defaults: new { controller = "OAuth2ResourceServer", action = "Register" });

                    //  **管理 API**（RFC 7592。#307 の段階 2）。
                    //    **同じ URL（`…/register/{client_id}`）に 3 つの口**が在る。
                    //    **メソッドの振り分けは、動作に付けた `[HttpGet]` /
                    //    `[HttpPut]` / `[HttpDelete]` が決める**
                    //    （**Core は、メソッドに合う終点を選ぶ**ので、経路は 3 本でよい）。
                    string managementPattern =
                        Config.DcrRegistrationEndpoint.Substring(1) + "/{client_id}";

                    endpoints.MapControllerRoute(
                        name: "ClientRegistrationRead",
                        pattern: managementPattern,
                        defaults: new { controller = "OAuth2ResourceServer", action = "ReadClient" });

                    endpoints.MapControllerRoute(
                        name: "ClientRegistrationUpdate",
                        pattern: managementPattern,
                        defaults: new { controller = "OAuth2ResourceServer", action = "UpdateClient" });

                    endpoints.MapControllerRoute(
                        name: "ClientRegistrationDelete",
                        pattern: managementPattern,
                        defaults: new { controller = "OAuth2ResourceServer", action = "DeleteClient" });
                }
                #endregion

                endpoints.MapControllerRoute(
                    name: "default",
                    pattern: "{controller=Home}/{action=Index}/{id?}");
            });
        }

        /// <summary>
        /// This method gets called by the runtime.
        /// Use this method to add services to the container.
        /// </summary>
        /// <param name="services">IServiceCollection</param>
        public void ConfigureServices(IServiceCollection services)
        {
            // 構成情報から、AppConfiguration SectionをAppConfiguration Classへバインドするようなケース。
            //services.Configure<AppConfiguration>(Configuration.GetSection("AppConfiguration"));

            // HttpContextのマイグレーション用
            services._AddHttpContextAccessor();

            #region DataProtection の鍵の永続化（#251。C-13）

            // **鍵の置き場を指定しないと、%LOCALAPPDATA% 配下に置かれる**（コンテナでは揮発）。
            //   そうすると —
            //     ・**再起動で認証 Cookie と AntiForgery トークンが全て無効**になる
            //     ・**複数インスタンスでインスタンス間の Cookie が通らない**
            //     ・**メール確認 / パスワード リセットのリンクが切れる**
            //       （DataProtectorTokenProvider が使う）
            //
            //   **net48 の <machineKey> と同じ役割**だが、**鍵そのものは設定に書かない。**
            //   **鍵は自動生成・自動ローテーションされ、その「置き場」を共有する。**
            //
            //   **access_token / id_token には影響しない**（JWS。自前の署名鍵）。
            //   **PPID にも影響しない**（SaltParameter から導出）。
            //   **認可コード / refresh_token にも影響しない**（サーバ側のストアに保存）。
            //   つまり「発行済みのトークンが無効になる」話ではなく、
            //   **「画面のセッションが切れる」**話である。
            //
            // **未設定なら、従来どおり何もしない**（下位互換）。
            if (!string.IsNullOrEmpty(Config.DataProtectionKeyPath))
            {
                services.AddDataProtection()
                    .PersistKeysToFileSystem(
                        new DirectoryInfo(Config.DataProtectionKeyPath))
                    // **アプリケーション名も固定する**（#279。上流 #541）。
                    //   **既定ではコンテンツ ルートのパスから決まる**ため、
                    //   **鍵を共有していても、配置先のパスが違うと復号できない**
                    //   （Windows の `C:\…` とコンテナの `/app` など）。
                    //   **症状は「ログインし直しになる」だけなので、気付きにくい。**
                    .SetApplicationName(Const.DataProtectionApplicationName);

                // **鍵リングは平文の XML である。** マウント先の保護は運用側の責任。
                //   証明書で包む（ProtectKeysWithCertificate）かどうかは、ここでは決めない。
            }

            #endregion

            #region Cookie ポリシー（#279。上流 #541）

            //  **`Configure` 側の `app.UseCookiePolicy()` が、ここの設定を使う。**
            //    **以前は `Configure` 側で引数を渡しており、ここは効いていなかった。**
            //    **値は、効いていた側（`Configure` 側の引数）をそのまま移している。**
            services.Configure<CookiePolicyOptions>(options =>
            {
                options.HttpOnly = HttpOnlyPolicy.Always;

                // https://github.com/aspnet/Security/issues/1822
                //   **`Strict` にしない。** ID 連携の外部ログインや
                //   `response_mode=form_post` の戻りで、Cookie が送られなくなる。
                //
                //   **明示を外すと、`samesite` 属性ごと出なくなる**（#279 で実測）。
                //   **「`Lax` に格上げされる」ではない。**
                //   属性が無ければ**ブラウザ側の既定（Chrome は `Lax`）**が適用されるので、
                //   **結果として `None` ではなくなる。**
                //   **`RT-279.1` が、この属性を見て固定している。**
                options.MinimumSameSitePolicy = SameSiteMode.None;

                // **Cookie の Secure 属性**（#566 で既定（空）を強制にした。ASVS 5.0.0 3.3.1）。
                //   **平文 HTTP の環境で強制すると、Cookie が送られず
                //   サインインできなくなる**ので、そのときだけ `sameasrequest` にする。
                //   **強制すると、Cookie の名前に `__Host-` も付く**（`Config.PrefixedCookieName`）。
                if (Config.CookieSecurePolicyAlways)
                {
                    options.Secure = CookieSecurePolicy.Always;
                }

                // **同意の確認は、明示的に書かない**（＝ 既定の false のまま）。
                //   **以前は `options.CheckConsentNeeded = context => true;` と書いてあったが、
                //   `Configure` 側で引数を渡していたため効いていなかった。**
                //   **有効にすると、同意前は必須でない Cookie（セッションを含む）が
                //   送られなくなる**ので、挙動が変わる。
                //   **同意を取る画面を用意したうえで有効にすること**（この Issue では変えない）。
            });

            #endregion

            #region セッションの置き場（#256）

            //  **プロセス内だと、インスタンスを増やすと壊れる。**
            //    要求が別のインスタンスへ回ると、セッションに置いた値が読めない
            //    （ID フェデレーションの `state` / `nonce` / `code_verifier`、
            //     自己テスト画面の値、管理画面の `access_token`、FIDO2 の challenge）。
            //
            //  **`UserStoreType` と同じ流儀で選ぶ**（`SessionStoreType`）。
            //    **書かなければ `mem`**（＝ 従来どおり）。
            //
            //  **net48 版は `Web.config` の `sessionState` で選ぶ**ので、ここは net10.0 版だけの話。
            //
            //  **Oracle / PostgreSQL 用の `IDistributedCache` は標準に無い。**
            //    **3 方言は揃わない**ので、それらのストアで複数インスタンスにするなら `redis`。
            if (Config.SessionStoreType != EnumSessionStoreType.Memory
                && string.IsNullOrEmpty(Config.SessionStoreConnectionString))
            {
                // **ここで落とす。** 接続文字列が無いと、
                //   `IDistributedCache` は**最初にセッションを触った時に**落ちる。
                //   起動は通ってしまうので、**画面が 500 を返すだけで理由が分からない。**
                throw new InvalidOperationException(string.Format(
                    Resources.Diagnostics.SessionStoreConnectionStringRequired, Config.SessionStoreType));
            }

            switch (Config.SessionStoreType)
            {
                case EnumSessionStoreType.SqlServer:

                    // **テーブルが要る**（`Create_SessionCache.sql`）。
                    //   スキーマ名・テーブル名は `Const` に置いてある（DDL と食い違わせない）。
                    services.AddDistributedSqlServerCache(options =>
                    {
                        options.ConnectionString = Config.SessionStoreConnectionString;
                        options.SchemaName = Const.SessionCacheSchemaName;
                        options.TableName = Const.SessionCacheTableName;
                    });

                    break;

                case EnumSessionStoreType.Redis:

                    // **方言に依らない。** `UserStoreType` が `ora` / `npg` でも使える。
                    services.AddStackExchangeRedisCache(options =>
                    {
                        options.Configuration = Config.SessionStoreConnectionString;
                    });

                    break;

                default:

                    // **プロセス内**（既定）。**単一インスタンスなら、これで足りる。**
                    services.AddDistributedMemoryCache();

                    break;
            }

            #endregion

            // Sessionを使用する。
            services.AddSession();

            // Core 3.0のテンプレートではUseMvcの
            // 代わりにこれらを使用するようになった。
            services
                .AddControllersWithViews(options =>
                {
                    // **画面の応答に、枠への埋め込みを防ぐヘッダを付ける**（#475。FrameOptionsFilter）。
                    //   **偽造防止の部品は、Cookie を新しく作った応答にしか付けない**ので、部品に任せない。
                    options.Filters.Add(new FrameOptionsFilter());

                    // **2FA を求める利用者（RequireTwoFactorFor）を、2FA を有効にするまで 2FA の設定へ送る**（#569。TwoFactorEnrollmentFilter）。
                    options.Filters.Add(new TwoFactorEnrollmentFilter());
                })// MVC & WebAPI
                .AddNewtonsoftJson();// JSON シリアライザの変更

            #region Add Frameworks

            // 一般的な Webアプリでは、
            // EF, Identity, MVC などのミドルウェア サービスを登録する。
            // ミドルウェアの実行順序は、IStartupFilter の登録順に設定される。

            // EF
            //services.AddDbContext<ApplicationDbContext>(options =>
            //    options.UseSqlServer(Configuration.GetConnectionString("DefaultConnection")));

            // AddMvc
            services.AddMvc();

            // **TempData の Cookie の名前にも接頭辞を付ける**（#255）。
            //   **空なら既定のまま**（`.AspNetCore.Mvc.CookieTempDataProvider`）。
            //
            //   **同じホストに 2 つ立てると、この Cookie も上書きし合う**
            //   （Cookie のスコープにポートは入らないため）。
            //   **中身は配備ごとの鍵で守られており相手は読めない**が、**消えるので
            //   画面のメッセージ（[TempData] ErrorMessage など）が出なくなる。**
            //
            //   **net10.0 版だけの話。** net48 版の TempData はセッションに載る。
            //   **PostConfigure で掛ける。** 既定の名前が入った後に読みたいため
            //   （Configure だと、既定が入る前に走る余地がある）。
            //
            //   **Secure を強制する配備では、`CookieNamePrefix` が空でも掛ける**（`__Host-` を付ける。#566）。
            //   **`__Host-` は `Path=/` でなければブラウザが捨てる**ので、パスも `/` にする
            //   （枠組みの既定は、アプリのパス（`/MultiPurposeAuthSite`）。`UseHostCookiePath`）。
            if (Config.CookieNamesArePrefixed)
            {
                services.PostConfigure<CookieTempDataProviderOptions>(options =>
                {
                    options.Cookie.Name = Config.PrefixedCookieName(options.Cookie.Name);
                    Startup.UseHostCookiePath(options.Cookie);
                });

                // **AntiForgery の Cookie にも掛ける**（#282）。
                //   **既定の名前は DataProtection の識別子から導かれる**ので、
                //   **#279 で SetApplicationName を入れた後は、
                //   `DataProtectionKeyPath` を設定した配備同士が同じ名前になる**
                //   （実測 : 置き場の有無だけで名前が変わった。#282）。
                //
                //   **Cookie のスコープにポートは入らない**（RFC 6265 §8.5）ので、
                //   **同じホストに 2 つ建てると互いに上書きする。**
                //   **検証は落とす側に倒れる**（復号できなければ拒む）ので、
                //   **CSRF の穴にはならないが、正しい POST が 400 になる。**
                services.PostConfigure<AntiforgeryOptions>(options =>
                {
                    options.Cookie.Name = Config.PrefixedCookieName(options.Cookie.Name);
                    Startup.UseHostCookiePath(options.Cookie);
                });

                // **Identity が使う Cookie すべてに掛ける**（#255）。
                //   **AuthCookieName で名前を決めた後**に付けたいので、PostConfigure で行う。
                //   AuthCookieName が空でも、**枠組みの既定名に接頭辞が付く**（#283 でそうした）。
                //
                //   **サインインの Cookie（Application）だけでは足りない。**
                //   **外部ログイン（External）は ID フェデレーションと外部 IdP の途中で使い**、
                //   **2 要素認証（TwoFactor*）も同じように途中の状態を持つ。**
                //   **これらが混ざると、連携や 2FA の途中で別のサイトの状態を掴む。**
                string[] identitySchemes = new string[]
                {
                    IdentityConstants.ApplicationScheme,
                    IdentityConstants.ExternalScheme,
                    IdentityConstants.TwoFactorUserIdScheme,
                    IdentityConstants.TwoFactorRememberMeScheme
                };

                foreach (string scheme in identitySchemes)
                {
                    services.PostConfigure<CookieAuthenticationOptions>(
                        scheme, options =>
                        {
                            //  **空のときは、枠組みと同じ規則で組み立ててから掛ける**（#283）。
                            //
                            //  **こちら側の PostConfigure は、AddIdentity（下の方）より先に登録されている。**
                            //    IPostConfigureOptions は**登録順に走る**ので、
                            //    **枠組みが既定名を入れる前にここが走る。**
                            //
                            //  **Identity.Application だけが null になる**（実測。#283）。
                            //    External / TwoFactorUserId は AddIdentity が Configure で名前を入れているが、
                            //    **Application の名前を決めるのは ConfigureApplicationCookie であり、
                            //    AuthCookieName が空のときは何も入れない。**
                            //
                            //  **null を代入すると CookieBuilder が弾く**ので、
                            //    **起動後の最初の要求から 500 になっていた**（#283）。
                            //
                            //  **「空なら代入しない」では直らない。**
                            //    **認証 Cookie だけ接頭辞が付かないままになり**、
                            //    **#255 が防ごうとした奪い合いが、一番困るところで起きる。**
                            //
                            //  **net48 版は同じ手当てを入れてある**（App_Start/StartupAuth.cs。#255）。
                            string baseCookieName = string.IsNullOrEmpty(options.Cookie.Name)
                                ? CookieAuthenticationDefaults.CookiePrefix + scheme
                                : options.Cookie.Name;

                            options.Cookie.Name = Config.PrefixedCookieName(baseCookieName);
                            Startup.UseHostCookiePath(options.Cookie);
                        });
                }
            }

            // AddCors（#265）
            //
            //   **口の性質で分ける。** 既定のポリシーは置かない（属性で選ぶ）。
            //
            //   | ポリシー | 付ける口 |
            //   |---|---|
            //   | MpasPublicDocs  | `.well-known/openid-configuration` / `jwkcerts` / `samlmetadata` |
            //   | MpasBrowserApi  | `/token` `/userinfo` `/SetDeviceToken` `/ciba_result` `/2fa_result` |
            //   | （付けない）    | `/revoke` `/introspect` `/device_authz` `/ciba_authz` `/par` `/ros` |
            //
            //   **`AllowCredentials` は、どちらにも付けない。**
            //   **Cookie で通る口をこの範囲に入れない**ためである
            //   （入れると、他オリジンの JS から利用者の資格情報で呼べる）。
            services.AddCors(o =>
            {
                // **公開情報。** 誰でも読んでよい（RP の検出に使う）。
                o.AddPolicy(Const.CorsPolicyPublicDocs, builder =>
                {
                    builder
                    .AllowAnyOrigin()
                    .WithMethods("GET")
                    .AllowAnyHeader();
                });

                // **ブラウザから叩く口。** **許すオリジンだけ。**
                //   **1 件も無ければ、どのオリジンも通さない**（安全側の既定）。
                //
                //   **要求ごとに判定する**（#266）。**起動時に配列を固定しない。**
                //   **画面から登録したクライアントのオリジンは、起動の後に増える**
                //   （種データも含めて、サイトが動き出してから作られる）。
                //   `GetCorsAllowedOrigins` は**毎回作る**（#271）。
                //   **呼ばれるのは `Origin` 付きの要求のときだけ**で、読むのは
                //   URI 関連の 6 列だけ（#270）。キャッシュは取りこぼしを生んでいた。
                o.AddPolicy(Const.CorsPolicyBrowserApi, builder =>
                {
                    builder
                    .SetIsOriginAllowed(origin =>
                        CmnEndpoints.GetCorsAllowedOrigins().Contains(origin))
                    .AllowAnyMethod()
                    .AllowAnyHeader();
                });

                // **自己テスト用の口（ValuesController）だけが使う。**
                //   `Config.IsLockedDownTestEndpoints` が true の配備では、その口自体が閉じる。
                o.AddPolicy("AllowAllOrigins", builder =>
                {
                    builder
                    .AllowAnyOrigin()
                    .AllowAnyMethod()
                    .AllowAnyHeader();
                });
            });

            #region ASP.NET Core Identity

            // must be added before AddIdentity()
            services.AddScoped<IPasswordHasher<ApplicationUser>, CustomPasswordHasher<ApplicationUser>>();
            services.AddScoped<ISecurityStampValidator, SecurityStampValidator<ApplicationUser>>();

            services.AddIdentity<ApplicationUser, ApplicationRole>()
                //.AddEntityFrameworkStores<ApplicationDbContext>()
                .AddUserStore<UserStoreCore>()
                .AddUserManager<UserManagerCore>() // 楽観排他の競合をやり直す（#316）
                .AddPasswordValidator<DenyListPasswordValidator>() // 使わせないパスワード（よく使われる・文脈に固有の語）を断る（#567）
                .AddRoleStore<RoleStoreCore>()
                .AddDefaultTokenProviders()
                // 認証アプリのコードは、前後 1 刻みだけで受ける（OWASP ASVS 5.0.0 6.5.5。部品の既定は前後 2 刻み。#585）
                .AddTokenProvider<NarrowAuthenticatorTokenProvider>(TokenOptions.DefaultAuthenticatorProvider);
            
            // Add application services.
            services.AddTransient<IUserStore<ApplicationUser>, UserStoreCore>();
            services.AddTransient<IRoleStore<ApplicationRole>, RoleStoreCore>();
            services.AddTransient<IEmailSender, EmailSender>();
            services.AddTransient<ISmsSender, SmsSender>();

            #region 認証

            #region IdentityOptions

            Action<IdentityOptions> IdentityOptionsConf = new Action<IdentityOptions>(idOptions =>
                {
                    // ユーザー
                    // https://docs.microsoft.com/ja-jp/aspnet/core/security/authentication/identity-configuration?view=aspnetcore-2.2#user
                    // **利用者名の文字の制限を、net48 の AllowOnlyAlphanumericUserNames に合わせる**（#294）。
                    //   以前は設定を読まず、常に枠組みの既定（英数字と -._@+）だった。
                    //   **空白や日本語を含む上流の name で、外部ログインの利用者を作れなかった。**
                    //   false なら制限しない（空にすると、UserValidator は文字を調べない）。
                    //   true なら、枠組みの既定のまま。
                    if (!Config.AllowOnlyAlphanumericUserNames)
                    {
                        idOptions.User.AllowedUserNameCharacters = "";
                    }

                    // **メアドは常に一意**（#151 の段階 3）。
                    //   **利用者名とメアドの両方でサインインできる**ので、
                    //   **メアドが一意でないと FindByEmailAsync が成り立たない。**
                    //   以前は RequireUniqueEmail の設定で切り替えていた（その設定は落とした）。
                    idOptions.User.RequireUniqueEmail = true;

                    // サインイン
                    // https://docs.microsoft.com/ja-jp/aspnet/core/security/authentication/identity-configuration?view=aspnetcore-2.2#sign-in
                    idOptions.SignIn.RequireConfirmedEmail = false;
                    idOptions.SignIn.RequireConfirmedPhoneNumber = false;

                    // パスワード検証（8文字以上の大文字・小文字、数値、記号
                    // https://docs.microsoft.com/ja-jp/aspnet/core/security/authentication/identity-configuration?view=aspnetcore-2.2#password
                    idOptions.Password.RequiredLength = Config.RequiredLength;
                    idOptions.Password.RequireNonAlphanumeric = Config.RequireNonLetterOrDigit;
                    idOptions.Password.RequireDigit = Config.RequireDigit;
                    idOptions.Password.RequireLowercase = Config.RequireLowercase;
                    idOptions.Password.RequireUppercase = Config.RequireUppercase;

                    // ユーザ ロックアウト
                    // https://docs.microsoft.com/ja-jp/aspnet/core/security/authentication/identity-configuration?view=aspnetcore-2.2#lockout
                    idOptions.Lockout.DefaultLockoutTimeSpan = Config.DefaultAccountLockoutTimeSpanFromSeconds;
                    idOptions.Lockout.MaxFailedAccessAttempts = Config.MaxFailedAccessAttemptsBeforeLockout;
                    idOptions.Lockout.AllowedForNewUsers = Config.UserLockoutEnabledByDefault;

                    // 二要素認証

                    // トークン
                    // https://docs.microsoft.com/ja-jp/aspnet/core/security/authentication/identity-configuration?view=aspnetcore-2.2#tokens
                    //idOptions.Tokens...

                });

            services.Configure<IdentityOptions>(IdentityOptionsConf);

            #endregion

            #region AuthOptions

            AuthenticationBuilder authenticationBuilder = services.AddAuthentication();

            #region AuthCookie

            // **スキーム "Cookies" の登録は、外せない（#223）。**
            //   Open棟梁のフレームワーク（MyMVCCoreFilterAttribute）がこのスキームを参照するため、
            //   登録が無いと、次の例外で落ちる。
            //     No authentication handler is registered for the scheme 'Cookies'.
            //
            //   **ただし、このサイトがサインインに使うのは Identity.Application。**
            //   ここに LoginPath や ExpireTimeSpan を書いても**効かない**ので、書かない。
            //   実際の設定は、下の ConfigureApplicationCookie で行う。
            authenticationBuilder.AddCookie();

            // **ASP.NET Core Identity のクッキー（Identity.Application）を設定する（#223）。**
            //
            //   以前は authenticationBuilder.AddCookie(options => ...) に書いていたが、
            //   **それはスキーム "Cookies" の設定で、サインインには使われていなかった。**
            //   AddIdentity が既定のスキームを Identity.Application にするため、
            //   **書いた設定が 1 つも効いていなかった**（LoginPath も ExpireTimeSpan も）。
            //
            //   ConfigureApplicationCookie は Identity.Application を設定するので、
            //   ここに書いたことが実際に効く。**AddIdentity より後に呼ぶこと。**
            services.ConfigureApplicationCookie(options =>
                {
                    // **接頭辞を直書きしない。** PathBase は実行時に前置される
                    //   （IIS Express の仮想アプリでは /MultiPurposeAuthSite が付く）。
                    options.LoginPath = "/Account/Login";
                    options.LogoutPath = "/Account/Logout";
                    options.ReturnUrlParameter = CookieAuthenticationDefaults.ReturnUrlParameter;

                    // **net48 と同じ設定キーで揃える**（App_Start/StartupAuth.cs）。
                    //   以前の net10.0 は、この 2 つを読んでいなかった。
                    options.ExpireTimeSpan = Config.AuthCookieExpiresFromHours;
                    options.SlidingExpiration = Config.AuthCookieSlidingExpiration;

                    //options.AccessDeniedPath = "/Identity/Account/AccessDenied";

                    // **Cookie の名前を設定で変えられるようにする**（#250 の段階 4）。
                    //   **空なら既定のまま**（`.AspNetCore.Identity.Application`）。
                    //   **同じホストに 2 つ立てるときだけ指定する**
                    //   （Cookie のスコープにポートは入らないため、
                    //     上流と下流を同じホストで動かすと、同名の Cookie が奪い合いになる）。
                    if (!string.IsNullOrEmpty(Config.AuthCookieName))
                    {
                        options.Cookie.Name = Config.AuthCookieName;
                    }

                    options.Cookie.HttpOnly = true;

                    // ※ SecurityStamp の検証（OnValidatePrincipal）は、Identity が既定で設定しており、
                    //    間隔は SecurityStampValidatorOptions.ValidationInterval で指定している（下の方）。
                    //    **その前に、セッションの絶対の上限を確かめる**（OWASP ASVS 5.0.0 7.3.2。#568。`SessionLifetime`）。
                    //    **以前は、スライドで延び続け、使い続ける限りサインインしたままだった。**
                    Func<CookieValidatePrincipalContext, Task> validateSecurityStamp = options.Events.OnValidatePrincipal;
                    options.Events.OnValidatePrincipal = context => Startup.ValidateSessionLifetimeAsync(context, validateSecurityStamp);
                    options.Events.OnSigningIn = Startup.WriteSessionSignedInAt;
                    //    **サインアウトで、その端末のセッションの記録だけを消す**（#579。人の判断。`UserSessionProvider`）。
                    options.Events.OnSigningOut = Startup.EndRecordedSession;

                    //   **ロールが足りずに断った要求（`[Authorize(Roles = …)]`）を、操作ログに残す**（#654。OWASP ASVS 5.0.0 16.3.2）。
                    //   断り方（既定の転送）は変えない。**サインインしていない要求（OnRedirectToLogin）は書かない**（net48 版の LoggedAuthorize と同じ）。
                    Func<RedirectContext<CookieAuthenticationOptions>, Task> redirectToAccessDenied = options.Events.OnRedirectToAccessDenied;
                    options.Events.OnRedirectToAccessDenied = context =>
                    {
                        Logging.MyAuthorizationFailureTrace(context.Request.Path.ToString(),
                            Logging.AuthzFailureReason.Forbidden, context.HttpContext.User);
                        return redirectToAccessDenied(context);
                    };
                });

            #endregion

            #region 外部ログイン

            // **プロバイダからの戻り（/signin-*）での失敗を記録する**（#294）。
            //   Correlation failed（相関 Cookie が届かない）や、code の交換の失敗はここで起きる。
            //   **Controller（ExternalLoginCallback）までは届かない**ので、そこのログには出ない。
            //   **記録するだけで、扱いは枠組みの既定のまま**（HandleResponse を呼ばない）。
            if (Config.MicrosoftAccountAuthentication)
            {
                authenticationBuilder.AddMicrosoftAccount(options =>
                {
                    options.ClientId = Config.MicrosoftAccountAuthenticationClientId;
                    options.ClientSecret = Config.MicrosoftAccountAuthenticationClientSecret;
                    options.Events.OnRemoteFailure = Startup.LogExternalLoginRemoteFailure;
                    options.BackchannelHttpHandler = Startup.ExternalLoginBackchannelHandler();
                });
            }
            if (Config.GoogleAuthentication)
            {
                authenticationBuilder.AddGoogle(options =>
                {
                    options.ClientId = Config.GoogleAuthenticationClientId;
                    options.ClientSecret = Config.GoogleAuthenticationClientSecret;
                    options.Events.OnRemoteFailure = Startup.LogExternalLoginRemoteFailure;
                    options.BackchannelHttpHandler = Startup.ExternalLoginBackchannelHandler();

                    // **email_verified をクレームに写す**（#140 の段階 1）。
                    //   Google は userinfo で email_verified を返すが、
                    //   **既定の ClaimActions には含まれない**ので、明示的に写す。
                    //   これが無いと、**Google はメアドを検証しているのに**
                    //   「言っていない」扱いになり、既存アカウントへのリンクが拒否される
                    //   （判定は Extensions.Sts.AccountLink）。
                    //
                    //   **他の 3 つ（Microsoft / Facebook / Twitter）には足さない。**
                    //     Microsoft : Graph の /me に相当するクレームが無い
                    //     Facebook  : verified はアカウントの検証で、メアドの検証ではない
                    //     Twitter   : メアド自体が返らないのが普通
                    options.ClaimActions.MapJsonKey(
                        OAuth2AndOIDCConst.email_verified, OAuth2AndOIDCConst.email_verified);
                });
            }
            // **Facebook / Twitter は取り下げた**（#249）。
            //   **動かないからではなく、維持コストが便益に見合わないため。**
            //   ・この 2 つだけ、メアドを取るための専用コードを抱えていた（net48 側）
            //   ・両アプリに二重にあり、外部 API の変更に追随する必要があった
            //   ・#140 の段階 1（C-23）以降、**検証済みのメアドを示せないので、
            //     既存アカウントへの自動リンクができない側に固定される**
            //
            //   **削除せずコメントアウトにしてある。**
            //   判断が変われば戻せるように、パッケージ参照と設定キーも残してある。
            //if (Config.FacebookAuthentication)
            //{
            //    authenticationBuilder.AddFacebook(options =>
            //    {
            //        options.AppId = Config.FacebookAuthenticationClientId;
            //        options.AppSecret = Config.FacebookAuthenticationClientSecret;
            //    });
            //}
            //if (Config.TwitterAuthentication)
            //{
            //    authenticationBuilder.AddTwitter(options =>
            //    {
            //        options.ConsumerKey = Config.TwitterAuthenticationClientId;
            //        options.ConsumerSecret = Config.TwitterAuthenticationClientSecret;
            //        options.RetrieveUserDetails = true;
            //    });
            //}
            #endregion

            #region OAuth2 / OIDC

            // スクラッチ実装

            #endregion

            #endregion

            services.Configure<SecurityStampValidatorOptions>(options =>
            {
                options.ValidationInterval = Config.SecurityStampValidateIntervalFromSeconds;
            });

            #endregion

            #endregion

            #region Forms認証
            //services.AddAuthentication(options =>
            //{
            //    options.DefaultChallengeScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            //    options.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            //    options.DefaultAuthenticateScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            //})
            //.AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
            //{
            //    options.LoginPath = new PathString("/Home/Login");
            //    //options.LogoutPath = new PathString("/Home/Logout");
            //    options.AccessDeniedPath = new PathString(GetConfigParameter.GetConfigValue("FxErrorScreenPath"));
            //    options.ReturnUrlParameter = "ReturnUrl";
            //    options.ExpireTimeSpan = TimeSpan.FromHours(1);
            //    options.SlidingExpiration = true;
            //    options.Cookie.HttpOnly = true;
            //    //options.DataProtectionProvider = DataProtectionProvider.Create(new DirectoryInfo(@"C:\artifacts"));
            //});
            #endregion

            #endregion
        }

        #endregion

        /// <summary>`__Host-` を付ける配備なら、Cookie のパスを `/` にする（#566）</summary>
        /// <param name="cookie">CookieBuilder</param>
        /// <remarks>
        /// **`__Host-` の接頭辞の Cookie は、`Path=/` でなければブラウザが捨てる**（RFC 6265bis §4.1.3.2）。
        /// 枠組みの既定のパスは、アプリのパス（仮想ディレクトリ `/MultiPurposeAuthSite`）なので、そろえる。
        /// **同じホストのほかのアプリにも送られるようになる**が、名前は `CookieNamePrefix` で分ける（net48 版はもとから `/`）。
        /// </remarks>
        private static void UseHostCookiePath(CookieBuilder cookie)
        {
            if (Config.CookieSecureRequired)
            {
                cookie.Path = "/";
            }
        }

        /// <summary>外部ログインの、プロバイダへの要求（トークン・ユーザー情報）の handler（#406）</summary>
        /// <returns>HttpMessageHandler</returns>
        /// <remarks>
        /// **プロキシの組は設定 `ProxyForExternalLogin` で選ぶ**（既定 `Internet`。net48 版と同じ）。
        /// **組のプロキシが無ければ OS の既定のプロキシ、`None` なら直接。**
        /// **以前は handler を指定せず、設定を見ずに常に OS の既定のプロキシだった**（`UseInternetProxy=true` でも効かなかった）。
        /// **相手の証明書の失効を確かめるかは `CheckCertificateRevocationForExternalLogin`**（#618。handler は両版とも CommonLibrary で作る）。
        /// </remarks>
        private static System.Net.Http.HttpMessageHandler ExternalLoginBackchannelHandler()
        {
            return MultiPurposeAuthSite.Network.OutboundCertificateRevocation.CreateExternalLoginHandler();
        }

        /// <summary>
        /// 要求のたびに、セッションの絶対の上限を確かめ、過ぎていなければ SecurityStamp を確かめる（#568）。
        /// </summary>
        /// <param name="context">CookieValidatePrincipalContext</param>
        /// <param name="validateSecurityStamp">Identity の既定の確かめ（SecurityStamp）</param>
        /// <returns>Task</returns>
        private static async Task ValidateSessionLifetimeAsync(
            CookieValidatePrincipalContext context, Func<CookieValidatePrincipalContext, Task> validateSecurityStamp)
        {
            bool written;

            if (SessionLifetime.IsExpired(context.Properties.Items, context.Properties.IssuedUtc,
                DateTimeOffset.UtcNow, Config.AuthCookieAbsoluteExpiresFromHours, out written))
            {
                //  **上限を過ぎた。** 断り、Cookie を消す（サインインの画面へ送られる）。
                Logging.MyOperationTrace(string.Format(
                    "The sign-in session of {0} reached the absolute lifetime.",
                    LogSanitizer.Sanitize(context.Principal?.Identity?.Name ?? "", Const.LogDetailMaxLength)));

                context.RejectPrincipal();
                await context.HttpContext.SignOutAsync(context.Scheme.Name);
                return;
            }

            if (written)
            {
                //  **時刻を持たないチケット**（#568 の前に出したもの）に書き込んだので、出し直す。
                context.ShouldRenew = true;
            }

            //  **セッションの記録を確かめる**（#579。`UserSessionProvider`）。
            //    **記録の無いチケット**（サインアウト・終える操作で消した後に写した Cookie、#579 の前に出したもの）**を断る。**
            string sessionId;
            string reason;
            if (!UserSessionProvider.Validate(context.Properties.Items,
                context.Principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value,
                context.Principal?.FindFirst(UserSessionProvider.SecurityStampClaimType)?.Value,
                out sessionId, out reason))
            {
                Logging.MyOperationTrace(string.Format(
                    "The sign-in session of {0} was refused: {1}.",
                    LogSanitizer.Sanitize(context.Principal?.Identity?.Name ?? "", Const.LogDetailMaxLength), reason));
                context.RejectPrincipal();
                await context.HttpContext.SignOutAsync(context.Scheme.Name);
                return;
            }

            //  **サインアウトで消すために控える**（`EndRecordedSession`）。
            context.HttpContext.Items[UserSessionProvider.CurrentKey] = sessionId;

            if (validateSecurityStamp != null)
            {
                await validateSecurityStamp(context);
            }
        }

        /// <summary>
        /// サインインするとき（チケットを作るとき）に、サインインした時刻を書く（#568）。
        /// </summary>
        /// <param name="context">CookieSigningInContext</param>
        /// <returns>Task</returns>
        /// <remarks>**管理画面の再サインイン**は、`HttpContext.Items` に置いた時刻を引き継ぐ（`SessionLifetime.CarryOverKey`）。</remarks>
        private static Task WriteSessionSignedInAt(CookieSigningInContext context)
        {
            SessionLifetime.OnSigningIn(context.Properties.Items,
                context.HttpContext.Items[SessionLifetime.CarryOverKey] as string, DateTimeOffset.UtcNow);

            //  **セッションの記録を作り、識別子をチケットに書く**（#579。管理画面の再サインインは、いまの記録を引き継ぐ）。
            UserSessionProvider.OnSigningIn(context.Properties.Items,
                context.Principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value,
                context.Principal?.FindFirst(UserSessionProvider.SecurityStampClaimType)?.Value,
                context.HttpContext.Items[UserSessionProvider.CarryOverKey] as string,
                context.HttpContext.Items[UserSessionProvider.CurrentKey] as string,
                context.HttpContext.Request.Headers["User-Agent"].ToString(),
                context.HttpContext.Connection.RemoteIpAddress?.ToString());

            return Task.CompletedTask;
        }

        /// <summary>
        /// サインアウトするときに、その端末のセッションの記録を消す（#579）。
        /// </summary>
        /// <param name="context">CookieSigningOutContext</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **消すのは、この要求の確かめで通った記録だけ**（`UserSessionProvider.CurrentKey`）。**ほかの端末のセッションは終えない**（人の判断）。
        /// **#559 から #579 までは、サインアウトで SecurityStamp を変え、すべての端末のセッションを終えていた。**
        /// **消せなくても（例外でも）、サインアウトは続ける**（Cookie は消す。記録は掃除で消える）。
        /// </remarks>
        private static Task EndRecordedSession(CookieSigningOutContext context)
        {
            string sessionId = context.HttpContext.Items[UserSessionProvider.CurrentKey] as string;

            if (!string.IsNullOrEmpty(sessionId))
            {
                try
                {
                    UserSessionProvider.Delete(sessionId);
                    context.HttpContext.Items.Remove(UserSessionProvider.CurrentKey);
                }
                catch (Exception ex)
                {
                    Logging.MyOperationTrace("The sign-in session could not be ended on sign-out: " + Logging.ExceptionSummary(ex));
                }
            }

            return Task.CompletedTask;
        }

        /// <summary>外部ログインの戻り（/signin-*）での失敗を記録する（#294）</summary>
        /// <param name="context">RemoteFailureContext</param>
        /// <returns>Task</returns>
        /// <remarks>**記録するだけ。** HandleResponse を呼ばないので、扱いは枠組みの既定のまま。</remarks>
        private static Task LogExternalLoginRemoteFailure(RemoteFailureContext context)
        {
            Logging.MyOperationTrace(string.Format(
                Resources.Diagnostics.LogExternalLoginRemoteFailure,
                context.Scheme.Name,
                LogSanitizer.Sanitize(context.Failure?.Message ?? "", Const.LogDetailMaxLength)));

            return Task.CompletedTask;
        }
    }
}
