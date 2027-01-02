//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：AccountController
//* クラス日本語名  ：AccountのController（テンプレート）の ID 連携
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/25  玄人 幸道         新規（AccountController.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         ID 連携の後は ReturnUrl へ戻す、同じ利用者を同時に作らない、サインインの結果を見る、クレームの入れ替え（#294）
//*  2026/11/01  玄人 幸道         コメントの参照先を SelfTestWebApi に直した（#321）
//*  2026/11/03  玄人 幸道         SAML2 の応答の署名の対象を、受け取ったままのクエリから取る（#294）
//*  2026/11/03  玄人 幸道         /userinfo に email・sub が無いときも、理由を OPERATION に記録する（#331）
//*  2026/11/06  玄人 幸道         aud の照合のコメントを、Open棟梁 が aud を照合するようになった後（OpenTouryo#601・#603）の状態に直した（#337）
//*  2026/11/06  玄人 幸道         コメントの設定キー SpRp_Isser を、改名後の SpRp_Issuer にした（OpenTouryo#666。#339）
//*  2026/11/14  玄人 幸道         SAML2 の ID 連携の要求に、上流の SSO の口を Destination として渡す（#391）
//*  2026/11/17  玄人 幸道         SAML2 の ID 連携は、応答の Audience を自分の entityID（要求の Issuer）と照合する（OpenTouryo#693 の版。#389）
//*  2026/11/17  玄人 幸道         SAML2 の ID 連携の要求を、上流の SSO の口のクエリに足す形でつなぐ（SAML Bindings §3.4.4.1。#393）
//*  2026/11/17  玄人 幸道         OIDC の ID 連携で上流の鍵が決まらなければ断る（鍵を指定しない IdToken.Verify に進まない。1:1 の構成の名残をなくした。#358）
//*  2026/11/30  玄人 幸道         ID 連携の途中の状態を、セッションから SameSite=None の Cookie に移し、状態が無い戻りは断る（上流が別のサイトでも戻れるように。#449）
//*  2026/12/03  玄人 幸道         IdToken.Verify を、必須のハッシュ・クレームを受ける版にし、None を明示した（トークン エンドポイントの ID トークンでは任意。OpenTouryo#734。#459）
//*  2026/12/10  玄人 幸道         ID 連携・外部ログインで、256 文字を超えるメアドと、画面の上限（64 文字）に収まらない利用者名を、理由の画面で断るようにした（#516）
//*  2026/12/10  玄人 幸道         ID 連携・外部ログインで、外部ログインの行に入らない長さの連携の鍵（sub・NameID・外部ログインの鍵）を、理由の画面で断るようにした（#518）
//*  2026/12/13  玄人 幸道         SAML2 の ID 連携の ACS で、検証に通った応答を 1 回だけ使わせる（送った要求の ID を記録する。SAML Profiles §4.1.4.5。#533）
//*  2026/12/15  玄人 幸道         ID 連携・外部ログインでも、2FA を有効にした利用者には 2FA を求め、メアドで自動に結び付けないようにした（#562）
//*  2026/12/15  玄人 幸道         ID 連携で、再認証を求められていれば上流にも求め（OIDC は prompt=login・max_age=0、SAML2 は ForceAuthn）、サインインの auth_time を上流の認証時刻にした（再認証を求めたのに上流が認証し直していなければ断る。#563）
//*  2026/12/16  玄人 幸道         上流の証明書の鍵を IdFederationJwks.KeyFromCertificate で作り、短い鍵（OpenTouryo#816）・読めない証明書で 500 にせず断る（#573・#554）
//*  2026/12/16  玄人 幸道         上流が認可応答に iss を返すと（上流の登録の設定か Discovery で）分かっているときは、iss の無い応答を断るようにした（RFC 9207 §2.4。#549）
//*  2026/12/18  玄人 幸道         上流の Token・UserInfo の口が https でなく、Open棟梁 の部品が送らずに断ったとき（ArgumentException）、500 にせずエラーの画面を出す（OpenTouryo#806。#577）
//*  2026/12/29  玄人 幸道         受けるメソッドを GET と POST に明示した（.NET のコード分析の CA5395。#602）
//*  2026/12/30  玄人 幸道         SAML2 の ID 連携の ACS が断ったときの操作ログに、理由の名前と要求の ID を足した（#631）
//*  2026/12/31  玄人 幸道         上流の登録が作らないとした上流（create_users=false）からは、初めて来た利用者を作らずに断る（OIDC・SAML2。#633）
//*  2026/12/31  玄人 幸道         ID 連携だけでサインインさせるドメインの利用者は、そのドメインを書いた上流からの ID 連携でだけサインインさせる（OIDC・SAML2。#639）
//*  2026/12/31  玄人 幸道         メアドが未確認の既存の利用者には、メアドで自動に結び付けないようにした（#642）
//*  2027/01/02  玄人 幸道         上流へ送る nonce を、暗号論的な乱数の 160 ビット（RandomToken）で作る（#647）
//*  2027/01/02  玄人 幸道         上流の Token・UserInfo の口がリダイレクトし、Open棟梁 の部品が辿った応答を断ったとき（InvalidOperationException）、500 にせずエラーの画面を出す（OpenTouryo#889。#658）
//*  2027/01/02  玄人 幸道         上流の Token・UserInfo の応答が読めない（リダイレクトを追わないので 3xx の空の本文など）とき、500 にせずエラーの画面を出す（#653）
//**********************************************************************************

/*
 * 上流の IdP との ID 連携（OIDC と SAML2）の開始とコールバック、
 * トークン・アサーションの検証、利用者の登録・更新を担うAccountControllerの一部
 *
 * - OIDC と SAML2 は、同じ 3 段の形に揃えてある（#286）。
 *   → 開始（StartIdFederationByOidc / StartIdFederationBySaml2）
 *   → 受け口（IDFederationRedirectEndPoint / IDFederationAssertionConsumerService。応答の検証まで）
 *   → 利用者の結び付け（SignInByIdFederationOidc / SignInByIdFederationSaml2）
 *
 * - 上流は複数持てる（#292）。どの上流へ送ったかを途中の状態の Cookie に控え、受け口（各 1 本）はそれで相手を引く（#449。以前はセッション）。
 * - 連携キーは (上流の Issuer, 主体の識別子)。OIDC は (iss, sub)、SAML2 は (EntityID, NameID)（#140 / #286）。
 * - 利用者の鍵はメアド（#151）。既存の利用者に結ぶのは、メアドが検証済みのときだけ（#140）。
 * - OIDC の認可要求には PKCE（S256）と 32 文字の state を付け、prompt=none は付けない（#140 / #287）。認可応答の iss を検証する（RFC 9207）。
 * - SAML2 の応答の検証の本体は Open棟梁 の SAML2Client.VerifyResponseWithReason。鍵は、メタデータ → 設定の .cer の順で決める（#291）。
 * - 完了しなかった理由は、OPERATION ログに残す（#253）。
*/

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.ViewModels;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.IdP;
using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Util.Sts;
using Sts = MultiPurposeAuthSite.Extensions.Sts;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Security.Claims;
using System.Security.Cryptography;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using AspNetId = Microsoft.AspNetCore.Identity;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;
using Touryo.Infrastructure.Public.Security.Jwt;
using Touryo.Infrastructure.Public.Security.Pwd;
using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite.Controllers
{
    // **AccountController の ID 連携**（partial。本体は AccountController.cs）
    public partial class AccountController
    {
        #region OIDC

        // StartIdFederationByOidcは、新設のStartIdFederationBySaml2に合わせて切り出された（#286）。

        /// <summary>OIDC の ID 連携を始める（上流へ認可要求を送る）</summary>
        /// <param name="uid">サインイン画面に入力された値（`login_hint` にそのまま渡す）</param>
        /// <returns>ActionResult（上流の認可エンドポイントへのリダイレクト）</returns>
        /// <remarks>
        /// **SAML2 側（`StartIdFederationBySaml2`）と同じ位置づけ**である（#286）。
        ///
        /// | | |
        /// |---|---|
        /// | 宛先 | `IdFederationAuthorizeEndpoint`（上流の認可エンドポイント） |
        /// | 応答の受け取り | `response_mode=form_post`（`IdFederationRedirectEndpoint`） |
        /// | PKCE | **S256 を付ける**（#140） |
        /// | `prompt` | **付けない**（#287。利用者が押す導線で UI を禁じない） |
        /// | `login_hint` | **画面の入力値をそのまま渡す**（#151） |
        /// </remarks>
        private ActionResult StartIdFederationByOidc(string uid, IdFederationUpstream upstream, string returnUrl)
        {
            // upstream には、ID連携の1件設定、n件設定の、いずれかの1件が入る。どちらも null なら、上流が引けない。
            if (upstream == null)
            {
                //  **指定された上流が引けない**（登録が無い・無効・値が足りない）。
                //    **理由を残す**（#253）。**鍵は設定の名前なので、そのまま出してよい。**
                Logging.MyOperationTrace(
                    "The OIDC ID federation has no usable upstream. (IdFederationUpstreams)");

                return View("Error");
            }

            //  **入力された値を、そのまま `login_hint` として上流へ渡す**（#151）。
            //    利用者名でもメアドでもよい（上流がどう解釈するかは上流しだい）。
            //
            //  **自分の認可エンドポイントを組み立てていた行は落とした**（#286）。
            //    **参照されていなかった** — **宛先は上流の方**（`IdFederationAuthorizeEndpoint`）である。

            //  **client_id は、その上流に登録された自分の値**（#292）。
            string client_id = upstream.ClientId;

            // state // 記号は入れない。
            //   **32 文字にした**（#140）。10 文字では短い。
            //   PKCE があるので CSRF は守られるが、**推測しにくい方がよい。**
            string state = GetPassword.Generate(32, 0);
            this.SetIdFederationState(Const.IdFederationSigninState, state);

            //  **どの上流へ送ったかを控える**（#292）。
            //    **折り返し口は 1 本**なので、**戻ってきた側はこれで相手を引く。**
            this.SetIdFederationState(Const.IdFederationSigninUpstream, upstream.Key);

            //  **連携を始めた画面の ReturnUrl を控える**（#294。戻ってきたら、ここへ返す。以前は常に Home へ戻した）。
            this.SetIdFederationState(Const.IdFederationSigninReturnUrl, returnUrl ?? "");

            // redirect_uri
            string redirect_uri = Config.IdFederationRedirectEndpoint;

            // nonce（**暗号論的な乱数の 160 ビット**。小文字の base32 の 32 文字で、記号は入れない。#647）
            //  **以前は英数字 20 文字（約 119 ビット）**で、ASVS 5.0.0 11.5.1 の 128 ビットに届かなかった。
            string nonce = MultiPurposeAuthSite.Util.Sts.RandomToken.Create();
            this.SetIdFederationState(Const.IdFederationSigninNonce, nonce);

            // ID連携に必要なscope
            string scope = Const.IdFederationScopes;

            // **PKCE を付ける**（#140）。
            //   これまで client_secret だけだった。**OAuth 2.1 は、秘密を持つ
            //   クライアントでも PKCE を付けることを求める**（コードの横取りに備える）。
            //   相手が PKCE を見ない OP でも、**余分なパラメタとして無視されるだけ**なので壊れない。
            string codeVerifier = GetPassword.Base64UrlSecret(50);
            this.SetIdFederationState(Const.IdFederationSigninVerifier, codeVerifier);

            //  **再認証を求められていれば、上流にも求める**（#563。OIDC Core 1.0 §3.1.2.1。印の時刻を控え、戻った ID トークンの auth_time と比べる）。
            //    **`max_age=0` も送る**（`prompt=login` と同じ意味で、**ID トークンに auth_time が必須になる**）。
            bool reAuth = this.MarkIdFederationReAuth().HasValue;

            //  **控えた状態を、Cookie に書く**（#449）。
            this.SaveIdFederationState();

            return Redirect(
                upstream.AuthorizeEndpoint +
                "?client_id=" + client_id +
                "&response_type=code" +
                "&scope=" + scope +
                "&state=" + state +
                "&nonce=" + nonce +
                "&redirect_uri=" + CustomEncode.UrlEncode(redirect_uri) +
                "&response_mode=form_post" +
                "&code_challenge="
                    + OAuth2AndOIDCClient.PKCE_S256_CodeChallengeMethod(codeVerifier) +
                "&code_challenge_method=" + OAuth2AndOIDCConst.PKCE_S256 +
                // `prompt=none` も `IsPassive` も送らない（手動の導線ではない）
                //  **ID トークンに auth_time を求める**（#563。OIDC Core 1.0 §5.5。サインインの auth_time を上流の認証時刻にする。対応しない OP は無視する）
                "&claims=" + CustomEncode.UrlEncode(IdFederationAuthTime.ClaimsRequest) +
                (reAuth ? "&prompt=" + OAuth2AndOIDCConst.PromptLogin + "&max_age=0" : "") +
                "&login_hint=" + uid); // + "&prompt=none");
        }

        /// <summary>
        /// IDFederationRedirectEndPoint
        /// OIDC, response_type=code, response_mode=form_post
        /// </summary>
        /// <param name="code">仲介コード</param>
        /// <param name="state">state</param>
        /// <param name="iss">issuer（RFC 9207）</param>
        /// <param name="error">エラー コード（エラー応答のとき）</param>
        /// <param name="error_description">エラーの説明（同上）</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <see cref="http://openid-foundation-japan.github.io/rfc6749.ja.html#code-authz-resp"/>
        /// <seealso cref="http://openid-foundation-japan.github.io/rfc6749.ja.html#token-req"/>
        // **受けるメソッドを明示する**（#602。CA5395）。上流の認可応答は、クエリ（GET）か form_post（POST）で届く。
        //   **ASP.NET Core では、[HttpGet] と [HttpPost] を並べると両方を受ける**（CA5395 は AcceptVerbs を認めない）。
        [HttpGet]
        [HttpPost]
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5391:Use antiforgery tokens in ASP.NET Core MVC controllers", Justification = "上流の OP から届く form_post の認可応答（OAuth 2.0 Form Post Response Mode §2）。偽造防止のトークンは付けられない。state と、開始で控えた値で確かめる（#449）。#602")]
        [AllowAnonymous]
        public async Task<ActionResult> IDFederationRedirectEndPoint(
            string code, string state, string iss,
            string error, string error_description)
        {
            if (!Config.IsLockedDownTestEndpoints)
            {
                #region どの上流から戻ってきたか

                // **開始で控えた状態が無ければ断る**（#449）。
                //   **以前は、無ければ照合の値も無いまま進んだ**（要求の `state` も無ければ、照合が通った）。
                //   **この利用者のブラウザで始めた連携の戻りだけを受ける**（RFC 6749 §10.12）。
                if (string.IsNullOrEmpty(this.GetIdFederationState(Const.IdFederationSigninState)))
                {
                    Logging.MyOperationTrace(
                        "The OIDC ID federation has no state of its start. (the state cookie is missing, expired or unreadable)");

                    return View("Error");
                }

                // **開始処理が控えた鍵**で引く（折り返し口は 1 本）。
                string upstreamKeyInState =
                    this.GetIdFederationState(Const.IdFederationSigninUpstream);

                IdFederationUpstream upstream = IdFederationUpstreams.GetOrDefault(
                    upstreamKeyInState, IdFederationUpstream.Oidc);

                if (upstream == null)
                {
                    // **相手が分からなければ、検証できない。** **理由を残す**（#253）。
                    Logging.MyOperationTrace(
                        "The OIDC ID federation could not resolve the upstream. (IdFederationUpstreams)");

                    return View("Error");
                }

                //  **結び付けで、この上流から初めての利用者を作ってよいかを見る**（#633）。
                this._idFederationUpstream = upstream;

                // エラー応答を受け取る（#287）。
                if (!string.IsNullOrEmpty(error))
                {
                    Logging.MyOperationTrace(string.Format(
                        "The ID federation ended with an error response. (error: {0}, description: {1})",
                        LogSanitizer.Sanitize(error),
                        LogSanitizer.Describe(error_description)));

                    return View("Error");
                }

                // **認可応答の `iss` を検証する**（RFC 9207。#140）。
                //   **Mix-Up 攻撃への対策**で、OAuth 2.1 が挙げているのはこの応答パラメタである。
                //   `id_token` の `iss` も照合しているが（IdToken.Verify → SpRp_Issuer）、
                //   **応答そのものを見ていなかった。**
                //
                //   **来なければ、上流が `iss` を返すと分かっているときだけ断る**（RFC 9207 §2.4。#549）。
                //   **以前は来なければ通していた。** **分かる手段は、上流の登録の設定 → 上流の Discovery の
                //   `authorization_response_iss_parameter_supported`**（`IdFederationIssRequirement`）。
                //   **どちらでも分からなければ、従来どおり通す**（RFC 9207 を実装していない OP がある）。
                if (string.IsNullOrEmpty(iss))
                {
                    if (await IdFederationIssRequirement.RequiresAsync(upstream))
                    {
                        Logging.MyOperationTrace(
                            "The authorization response had no iss, though the upstream is known to send it. (RFC 9207)");

                        return View("Error");
                    }
                }
                else if (!string.Equals(iss, upstream.Issuer, StringComparison.Ordinal))
                {
                    Logging.MyOperationTrace(
                        "The iss of the authorization response did not match the expected issuer.");

                    return View("Error");
                }

                #endregion

                // 結果を格納する変数。
                Dictionary<string, string> dic = null;
                OAuth2AuthorizationCodeGrantClientViewModel model = new OAuth2AuthorizationCodeGrantClientViewModel
                {
                    State = state,
                    Code = code
                };

                //  **その上流に登録された、自分の client_id / client_secret**（#292）。
                string client_id = upstream.ClientId;
                string client_secret = upstream.ClientSecret;

                // stateの検証
                if (state == this.GetIdFederationState(Const.IdFederationSigninState))
                {
                    // state正常

                    #region Code → Token

                    // codeからAccess Tokenを取得する。
                    string redirect_uri = Config.IdFederationRedirectEndpoint;

                    // PKCE の code_verifier を渡す（#140）。
                    string codeVerifier = this.GetIdFederationState(Const.IdFederationSigninVerifier);

                    // Tokenエンドポイントにアクセス。自己テストの WebAPI 呼び出し（SelfTestWebApi）は使わない（#140）。
                    //   SelfTestWebApi は、自己ホストをコンテナ化した配備（Windows 以外で OAuth2Containerizated* を設定）では、
                    //   宛先のホストを自分の認可サーバへ書き換える。相手は上流の IdP なので、その配備では宛先が変わって壊れる。
                    //  **Open棟梁 の部品は、https（かループバックの http）でない口へは送らず、`ArgumentException` で断る**（OpenTouryo#806）。
                    //    **上流の設定の誤りなので、500 にせず、理由を残してエラーの画面にする**（#577。設定 `OAuth2AndOidcRequireHttps=false` で外せる）。
                    //  **上流がリダイレクトした応答を部品が辿ったときも、`InvalidOperationException` で断る**（OpenTouryo#889）。
                    //    **同じく 500 にせず、理由を残してエラーの画面にする**（#658）。**#653 で共有の HttpClient が追わなくなったので、ふつうは通らない**（備えとして残す）。
                    try
                    {
                        model.Response = await OAuth2AndOIDCClient.GetAccessTokenByCodeAsync(
                                new Uri(upstream.TokenEndpoint),
                                client_id, client_secret, redirect_uri, code, codeVerifier);
                    }
                    catch (ArgumentException ex)
                    {
                        Logging.MyOperationTrace(
                            "The token request of the ID federation was refused by the framework: " + ex.Message);

                        return View("Error");
                    }
                    catch (InvalidOperationException ex)
                    {
                        //  **上流がリダイレクトし、部品が辿った応答を断った**（OpenTouryo#889。#658）。
                        //    **行には、リダイレクトと決めずに例外の型と文言を書く**（同じ型は、ほかの理由でも出る。部品の文言で見分ける）。
                        //    **行に上流の鍵を入れる**（E2E の RT-658.1 が、この行で断った理由を確かめる）。
                        Logging.MyOperationTrace(
                            "The token request of the ID federation was refused by the framework (InvalidOperationException) [upstream: " + upstream.Key + "]: " + ex.Message);

                        return View("Error");
                    }

                    //  **読めない応答（空・JSON のオブジェクトでない）は、500 にせず、理由を残してエラーの画面にする**（#653）。
                    //    **共有の HttpClient はリダイレクトを追わない**ので、上流が 3xx を返すと、部品はその本文（多くは空）を返す。
                    try
                    {
                        dic = JsonConvert.DeserializeObject<Dictionary<string, string>>(model.Response ?? "");
                    }
                    catch (JsonException)
                    {
                        dic = null;
                    }

                    if (dic == null)
                    {
                        Logging.MyOperationTrace(
                            "The token response of the ID federation could not be read [upstream: " + upstream.Key + "].");

                        return View("Error");
                    }

                    #endregion

                    #region id_token検証

                    string sub = "";
                    string nonce = "";
                    JObject jobj = null;

                    // **id_token の payload を取っておく**（#140）。
                    //   jobj は、この後 /userinfo の応答で上書きされる。
                    //   **連携キー（iss / sub）は、署名を検証した id_token 側から取る。**
                    JObject idTokenPayload = null;

                    if (dic.ContainsKey(OAuth2AndOIDCConst.IDToken))
                    {
                        // id_tokenがある。
                        string id_token = dic[OAuth2AndOIDCConst.IDToken];
                        string access_token = dic[OAuth2AndOIDCConst.AccessToken];

                        // OIDCのID連携で、上流の id_token の署名を検証する鍵
                        //   上流の値は n 件設定（IdFederationUpstreams の行・管理画面の行）から来る。
                        //   **n 件設定が無いときだけ**、1 件設定（IdFederation* の単数キー）から組み立てる（下位互換。#292）。
                        //
                        //   | 順 | 鍵 | n 件設定 | 1 件設定 |
                        //   |---|---|---|---|
                        //   | 1 | 上流の JWK Set を kid で引く（ロールオーバーに追随。#289 / #290） | jwk_set_uri、無ければ discovery_url → jwks_uri | IdFederationJwkSetUri、無ければ IdFederationOidcDiscoveryUrl → jwks_uri |
                        //   | 2 | 上流の証明書（1 が引けなかったときの受け皿） | cer_file_path | IdFederationOidcCerFilePath |
                        //   | 3 | **どちらも無ければ断る**（#358。以前は、この配備の設定の鍵で検証していた） | － | － |
                        //
                        //   **期待する iss** は、n 件設定は issuer、1 件設定は SpRp_Issuer。**空なら 1・2 は使えない**（断る）。
                        //   **自分の /jwkcerts（JwkSetUri）は、自分が発行するトークンの鍵を広告する口**で、ここでは使わない。
                        JWS upstreamKey = null;

                        if (!string.IsNullOrEmpty(upstream.Issuer))
                        {
                            // 上流の JWK Set（上の表の 1）から kid で引き、RS256 の鍵にする（#289 / #290）。
                            upstreamKey = await IdFederationJwks.GetKeyAsync(id_token, upstream);

                            // 引けなければ（届かない・kid が無い・使えない鍵）、上流の証明書（上の表の 2）に倒す。
                            //   **短い鍵（OpenTouryo#816）・読めない証明書は、例外にせず null**（理由を残す。この後、断る。#573）。
                            if (upstreamKey == null
                                && !string.IsNullOrEmpty(upstream.CerFilePath))
                            {
                                upstreamKey = IdFederationJwks.KeyFromCertificate(upstream.CerFilePath);
                            }
                        }
                        else if (!string.IsNullOrEmpty(upstream.CerFilePath))
                        {
                            // **証明書だけ在って期待する `iss` が空**なら、渡せない。
                            //   iss に対応する証明書である確証がなく、
                            //   鍵を指定する版の IdToken.Verify は iss が空なら例外にする（OpenTouryo#601）。
                            //   **この後、断る**（#358）。**理由を残す**（#253）。
                            Logging.MyOperationTrace("The ID federation has a certificate but no expected issuer.");
                        }
                        else
                        {
                            // iss も .cer も無い。**この後、断る**（#358。以前は鍵を指定しない版の IdToken.Verify に進んでいた）。
                            //   **理由を残す**（#253）。
                            //   **設定漏れ（issuer / cer_file_path、1 件設定では SpRp_Issuer / IdFederationOidcCerFilePath）と区別できるようにする。**
                            Logging.MyOperationTrace(
                                "The ID federation has neither an expected issuer nor a certificate.");
                        }

                        //  **上流の鍵が決まらなければ、断る**（#358）。
                        //    **以前は、鍵を指定しない版の IdToken.Verify（この配備の設定の鍵と SpRp_Issuer）に進んでいた**（1:1 のテスト構成の名残）。
                        //    **通るのは上流と下流が同じ鍵を持つ構成のときだけ**で、一般の上流では必ず落ち、**設定漏れが「鍵が合わない」として現れていた。**
                        //    **理由は上の分岐で残している**（#253）。**期待する iss は在るのに鍵が引けない**（jwks_uri に届かない・kid が無い、証明書も無い）ときは、ここで残す。
                        if (upstreamKey == null)
                        {
                            if (!string.IsNullOrEmpty(upstream.Issuer))
                            {
                                Logging.MyOperationTrace(
                                    "The ID federation could not determine the upstream key (no JWK for the id_token and no certificate).");
                            }

                            Logging.MyOperationTrace(
                                "The id_token of the ID federation was not accepted. (the upstream key was not determined)");

                            return View("Error");
                        }

                        // 鍵を指定する版（上流の鍵・期待する iss・aud）
                        //  **ハッシュ・クレームは必須にしない**（`HashClaimType.None`。OpenTouryo#734。#459）。
                        //    **トークン エンドポイントから受けた ID トークン**であり、OIDC Core 1.0 §3.1.3.6（Code フロー。at_hash は OPTIONAL）・
                        //    §3.3.3.6（Hybrid。"The at_hash and c_hash Claims MAY be omitted from the ID Token returned from the Token Endpoint"）。
                        //    **在れば照合する**（受けない版と同じ）。**必須にするのは、認可エンドポイントから受ける ID トークン**（§3.3.2.11）。
                        bool idTokenVerified = IdToken.Verify(
                            id_token, access_token, code, state,
                            upstreamKey, upstream.Issuer, upstream.ClientId, HashClaimType.None,
                            out sub, out nonce, out jobj);

                        bool nonceMatched =
                            (nonce == this.GetIdFederationState(Const.IdFederationSigninNonce));

                        //  **`aud` は、呼び出し側でも確認する**（#286・#337）。
                        //    **以前は `IdToken.Verify` がこの配備では `aud` を見なかった**（OpenTouryo#601）。
                        //    いまは、鍵を指定する版が `upstream.ClientId` を照合する（OpenTouryo#601・#603）。**ここでも重ねて照合する**（#358 で、鍵を指定しない版を使わなくなった後も残す。人と決めた）。
                        //    **Open棟梁 の照合が将来変わっても、この上流のクライアント ID で照合することを、ここで保つ**（`IdTokenAudience`）。
                        //
                        //    **期待値は、開始処理が `client_id` に使った値**（自分のクライアント ID）。
                        bool audMatched =
                            IdTokenAudience.Matches(jobj, upstream.ClientId);

                        if (idTokenVerified && nonceMatched && audMatched)
                        {
                            // id_token検証OK。
                            idTokenPayload = jobj;

                            //  **サインインの auth_time を、上流の認証時刻にする**（#563。OIDC Core 1.0 §2）。
                            //    **再認証を求めたのに、上流が認証し直していなければ断る**（OWASP ASVS 5.0.0 6.8.4）。
                            if (!this.DecideIdFederationAuthTime(IdFederationAuthTime.FromIdToken(jobj), "OIDC"))
                            {
                                return View("Error");
                            }
                        }
                        else
                        {
                            // id_token検証NG。
                            // **理由を残す**（#253）。署名・クレームの検証と nonce / aud の照合を分けて出す。
                            Logging.MyOperationTrace(string.Format(
                                "The id_token of the ID federation was not accepted. "
                                    + "(verified: {0}, nonce matched: {1}, aud matched: {2})",
                                idTokenVerified, nonceMatched, audMatched));

                            return View("Error");
                        }

                    }
                    else
                    {
                        // id_tokenがない。
                        // **理由を残す**（#253）
                        Logging.MyOperationTrace(
                            "The token response of the ID federation had no id_token.");

                        return View("Error");
                    }

                    #endregion

                    #region Userinfo処理

                    // Userinfoエンドポイントにアクセス。自己テストの WebAPI 呼び出し（SelfTestWebApi）は使わない（#246）。
                    //   SelfTestWebApi は、自己ホストをコンテナ化した配備（Windows 以外で OAuth2Containerizated* を設定）では、
                    //   宛先のホストを自分の認可サーバへ書き換える。相手は上流の IdP なので、その配備では宛先が変わって壊れる。
                    //  **Token の口と同じく、https でない口と、リダイレクトを辿った応答は部品が断る**（OpenTouryo#806・#889。#577・#658）。
                    string response;

                    try
                    {
                        response = await OAuth2AndOIDCClient.GetUserInfoAsync(
                            new Uri(upstream.UserInfoEndpoint), dic[OAuth2AndOIDCConst.AccessToken]);
                    }
                    catch (ArgumentException ex)
                    {
                        Logging.MyOperationTrace(
                            "The userinfo request of the ID federation was refused by the framework: " + ex.Message);

                        return View("Error");
                    }
                    catch (InvalidOperationException ex)
                    {
                        //  **上流がリダイレクトし、部品が辿った応答を断った**（OpenTouryo#889。#658）。
                        //    **行には、リダイレクトと決めずに例外の型と文言を書く**（同じ型は、ほかの理由でも出る。部品の文言で見分ける）。
                        //    **行に上流の鍵を入れる**（E2E の RT-658.1 が、この行で断った理由を確かめる）。
                        Logging.MyOperationTrace(
                            "The userinfo request of the ID federation was refused by the framework (InvalidOperationException) [upstream: " + upstream.Key + "]: " + ex.Message);

                        return View("Error");
                    }

                    // クレーム情報（ID情報とe-mail, name情報）を抽出
                    //  **読めない応答（空・JSON のオブジェクトでない）は、500 にせず、理由を残してエラーの画面にする**（#653。Token の応答と同じ）。
                    try
                    {
                        jobj = JsonConvert.DeserializeObject(response ?? "") as JObject;
                    }
                    catch (JsonException)
                    {
                        jobj = null;
                    }

                    if (jobj == null)
                    {
                        Logging.MyOperationTrace(
                            "The userinfo response of the ID federation could not be read [upstream: " + upstream.Key + "].");

                        return View("Error");
                    }

                    // **連携キーは (issuer, sub)**（#140）。
                    //   `sub` は OIDC の標準なので、**どの OP とも連携できる。**
                    //   **`iss` と `sub` は、署名を検証した id_token から取る**
                    //   （/userinfo の値は、この後で一致を確かめるだけに使う）。
                    string idpIssuer = (string)idTokenPayload[OAuth2AndOIDCConst.iss];
                    string federationKey = sub;

                    string name = (string)jobj[OAuth2AndOIDCConst.sub];
                    string email = (string)jobj[OAuth2AndOIDCConst.Scope_Email];

                    // **上流が「検証済み」と言っているか**（#140）。
                    //   相手が汎用認証サイトなら、/userinfo が email_verified を返す
                    //   （user.EmailConfirmed。#184 で真偽値に直してある）。
                    //   **JSON の真偽値なので、文字列にしてから渡す**（無ければ null）。
                    string emailVerified = (string)jobj[OAuth2AndOIDCConst.email_verified];

                    // **/userinfo の sub は、id_token の sub と一致しなければならない**
                    //   （OIDC Core §5.3.2。一致しなければトークンの取り違えを疑う）。
                    if (!string.Equals(name, sub, StringComparison.Ordinal))
                    {
                        Logging.MyOperationTrace(
                            "The sub of /userinfo did not match the sub of the id_token.");

                        return View("Error");
                    }

                    if (string.IsNullOrEmpty(idpIssuer))
                    {
                        // **iss が無い id_token は受けない**（連携キーが決まらない）。
                        Logging.MyOperationTrace("The id_token had no iss claim.");

                        return View("Error");
                    }

                    //  **`preferred_username` は、ここで取り出して渡す**（#286）。
                    //    **JSON を読むのは口の側**で、メソッドは値だけを受け取る。
                    string preferredUserName = (string)jobj[Const.PreferredUserNameClaim];

                    //  **ここから先は、利用者の結び付けとサインイン**（#286 で分けた）。
                    //    **SAML2 側と同じ形**である（`SignInByIdFederationSaml2`）。
                    return await this.SignInByIdFederationOidc(
                        idpIssuer, federationKey,
                        email, name, preferredUserName, emailVerified);

                    #endregion
                }
                else
                {
                    // **合わないときに理由を残す**（#253）。**値そのものは出さない**（有無と長さだけ）。
                    Logging.MyOperationTrace(string.Format(
                        "The state of the authorization response did not match the state of its start. (response: {0}, started: {1})",
                        LogSanitizer.Describe(state),
                        LogSanitizer.Describe(this.GetIdFederationState(Const.IdFederationSigninState))));
                }
            }
            else
            {
                // **塞いである**（#253）。**理由が残らないと、設定ミスと区別が付かない。**
                Logging.MyOperationTrace(
                    "The ID federation redirect endpoint is locked down. (IsLockedDownTestEndpoints)");
            }

            // **ここに来た理由を残す**（#253）。
            //   **上で個別のトレースを出していれば、その次の行として出る**（経路の終わりを示す）。
            //   **出ていなければ、利用者の作成や外部ログインの追加に失敗している。**
            Logging.MyOperationTrace("The ID federation did not complete. (the error view was returned)");

            return View("Error");
        }

        /// <summary>検証できた id_token と /userinfo で、利用者を結び付けてサインインする</summary>
        /// <param name="idpIssuer">上流の Issuer（`id_token` の `iss`）</param>
        /// <param name="federationKey">連携キー（`id_token` の `sub`）</param>
        /// <param name="email">メアド（`/userinfo` の `email`）</param>
        /// <param name="name">`/userinfo` の `sub`</param>
        /// <param name="preferredUserName">`preferred_username`（新規作成時の名前に使う）</param>
        /// <param name="emailVerified">上流が返した `email_verified`</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **SAML2 側（`SignInByIdFederationSaml2`）と同じ位置づけ**である（#286）。
        /// **「protocol の往復」と「利用者の結び付け」を分けてある。**
        ///
        /// | | OIDC（ここ） | SAML2 |
        /// |---|---|---|
        /// | 連携キー | `(id_token の iss, sub)` | `(上流の EntityID, NameID)` |
        /// | 利用者の鍵 | メアド | メアド（＝ `NameID`） |
        /// | 新規作成時の名前 | `preferred_username` → メアドの `@` より前 | メアドの `@` より前 |
        /// | 検証済みのメアドか | **上流の `email_verified`** | **`NameIDFormat=emailAddress` を検証済みとして扱う** |
        /// </remarks>
        private async Task<ActionResult> SignInByIdFederationOidc(
            string idpIssuer, string federationKey,
            string email, string name, string preferredUserName, string emailVerified)
        {
            //  **戻り先は、先に読み出しておく**（#294）。**サインインの後のセッションの初期化（InitSessionAfterlogin）が、セッションを捨てる**ため。
            this._idFederationReturnUrl = this.GetIdFederationState(Const.IdFederationSigninReturnUrl);

            //  **同じ利用者（メアド）を、同時に作らない**（#294。`UserCreationLock`。プロセスの中だけ）。
            using (await UserCreationLock.AcquireAsync(email))
            {
                return await this.SignInByIdFederationOidcCore(idpIssuer, federationKey, email, name, preferredUserName, emailVerified);
            }
        }

        /// <summary>OIDC の ID 連携の結び付けの本体（ロックの中で呼ぶ）</summary>
        private async Task<ActionResult> SignInByIdFederationOidcCore(
            string idpIssuer, string federationKey,
            string email, string name, string preferredUserName, string emailVerified)
        {
            IdentityResult idResult = null;
            AspNetId.SignInResult siResult = null;

            //  **クレームは、ここで組み立てる**（#286）。
            //    **口は値を渡すだけ**にして、SAML2 側と同じ形にしてある。
            Claim nameClaim = new Claim(OAuth2AndOIDCConst.UrnSubjectClaim, name);
            Claim emailClaim = new Claim(OAuth2AndOIDCConst.UrnEmailClaim, email);

            // **新規に作るときの利用者名**（#151）。
            //   **上流の sub は利用者名ではない**（既定が public = 利用者 ID）。
            //   **利用者名は preferred_username で受け取る**（上流が UserClaimsMapping で出す。#151）。
            //   **無ければメアドの「@」より前**（利用者名に `@` は禁じている）。
            //   **sub は見ない**（利用者を指す識別子であって、名前ではない）。
            //   **鍵はメアド**なので、**名前がどちらになっても同じ利用者に結び付く**（下の FindByEmailAsync はメアドで引く）。
            //   ここで決まるのは、**新規に作るときの名前だけ**である。

            //   **長さは、画面と同じ上限にそろえる**（#516）。収まる名前が無ければ null で、作るところで断る。
            string newUserName = UserIdentifier.NewUserNameFromExternal(preferredUserName, email);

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
            if (!UserIdentifier.IsWithinMaxLengthOfProviderKey(federationKey))
            {
                Logging.MyOperationTrace(string.Format(
                    "Rejected an external sign-in because the federation key is too long ({0} characters).", federationKey.Length));

                ViewBag.Reason = Resources.AccountViews.ExternalLoginValueTooLong;
                return View("ExternalLoginFailure");
            }

            // **ID 連携だけでサインインさせるドメインのメアドは、そのドメインを書いた上流からだけ受ける**（#639）。
            //   **上流が返したメアドで見る**（初めての利用者を作る・メアドで結び付く経路）。結び付いた利用者は、下で利用者の行のメアドでも見る。
            ActionResult refusedByDomain = this.RefuseIdFederationOnlyByOtherUpstream(email, null);

            if (refusedByDomain != null)
            {
                return refusedByDomain;
            }

            if (!string.IsNullOrWhiteSpace(email) && !string.IsNullOrWhiteSpace(name))
            {
                // クレーム情報（e-mail, name情報）を取得できた。

                // 既存の外部ログインを確認する。**新しい鍵（iss, sub）で引く**（#140。sub = federationKey）
                ApplicationUser user = await UserManager.FindByLoginAsync(idpIssuer, federationKey);

                if (user != null)
                {
                    // **結び付いた利用者の行のメアドでも見る**（上流が返すメアドが、利用者の行と違うことがある。#639）。
                    ActionResult refusedLinkedByDomain = this.RefuseIdFederationOnlyByOtherUpstream(user.Email, user);

                    if (refusedLinkedByDomain != null)
                    {
                        return refusedLinkedByDomain;
                    }

                    // 既存の外部ログインがある場合。

                    // ユーザーが既に外部ログインしている場合は、クレームをRemove, Addで更新し、
                    // **同じ種類の古いクレームを消してから足す**（#294）。
                    idResult = await this.ReplaceClaimAsync(user, emailClaim);
                    idResult = await this.ReplaceClaimAsync(user, nameClaim);

                    // SignInAsyncより、ExternalSignInAsyncが適切。
                    // 既存の外部ログインでサインイン。**新しい鍵（iss, sub）で**（#140。sub = federationKey）
                    siResult = await SignInManager.ExternalLoginSignInAsync(
                        idpIssuer, federationKey,
                        isPersistent: false, bypassTwoFactor: false); // 外部ログインの Cookie 永続化は常に false.

                    //  **2FA を有効にした利用者は、MPAS の 2FA も通す**（#562。上流のサインインだけでは入れない）。
                    if (siResult.RequiresTwoFactor)
                    {
                        return this.RedirectToTwoFactorAfterExternalSignIn(idpIssuer, user, this._idFederationReturnUrl);
                    }

                    //  **サインインできていなければ、先へ進めない**（#294。ロックアウトなど）。
                    if (!siResult.Succeeded)
                    {
                        return this.ExternalSignInFailed(idpIssuer, user, siResult);
                    }

                    // セッションの初期化
                    this.InitSessionAfterlogin(this._idFederationAuthTime);

                    // オペレーション・トレース・ログ出力
                    Logging.MyOperationTrace(string.Format("{0}({1}) has signed in with a verified external account.", user.Id, user.UserName));
                    // 連携を始めた画面の ReturnUrl へ戻る（#294。無ければ Home）
                    return this.RedirectAfterIdFederation();
                }
                else
                {
                    // 既存の外部ログインがない。

                    // AccountControllerで、ユーザーが既に外部ログインしていない場合は、
                    // 外部ログインだけで済むか、サインアップからかを確認する必要がある。

                    // サインアップ済みの可能性を探る。**鍵はメアド**（#151。メアドは常に在って一意）。
                    user = await UserManager.FindByEmailAsync(email);

                    if (user != null)
                    {
                        // サインアップ済み → 外部ログイン追加だけで済む

                        // **新しい鍵（iss, sub）で登録する**（#140）。
                        UserLoginInfo externalLoginInfo = new UserLoginInfo(idpIssuer, federationKey, idpIssuer);

                        AccountLinkCheck linkCheck = AccountLink.CheckLinkToExistingUser(emailVerified, user.EmailConfirmed);

                        // **結び付ける先の利用者のメアドが未確認なら、結び付けない**（#642）。
                        //   **未確認の利用者は、メアドの持ち主が作ったとは限らない**（サインアップは、確認の前にパスワードを決めさせる）。
                        if (linkCheck == AccountLinkCheck.NeedsConfirmedLocalEmail)
                        {
                            Logging.MyOperationTrace(string.Format(
                                "Rejected linking an ID federation login to {0}({1}) "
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
                                "Rejected linking an ID federation login to {0}({1}) "
                                + "because the upstream did not assert email_verified.",
                                user.Id, user.UserName));

                            ViewBag.Reason = Resources.AccountViews.ExternalLoginNeedsVerifiedEmail;

                            return View("ExternalLoginFailure");
                        }

                        // **2FA を有効にした利用者には、自動で結び付けない**（#562。2FA を通る前に、上流の利用者の行を残さない）。
                        if (await this.RefusesAutoLinkForTwoFactorAsync(user, idpIssuer))
                        {
                            return View("ExternalLoginFailure");
                        }

                        // 外部ログイン（ = UserLoginInfo ）の追加
                        // **メアドで引いているので、メアドの一致は自明**（#151）。
                        idResult = await UserManager.AddLoginAsync(user, externalLoginInfo);

                        // クレーム（emailClaim, nameClaim, etc.）の追加
                        if (idResult.Succeeded)
                        {
                            idResult = await UserManager.AddClaimAsync(user, emailClaim);
                            idResult = await UserManager.AddClaimAsync(user, nameClaim);
                            // 保存するクレームを足すなら、ここ
                            // ・・・
                            // ・・・
                            // ・・・
                        }

                        // 上記の結果の確認
                        if (idResult.Succeeded)
                        {
                            // SignInAsync、ExternalSignInAsync
                            // 通常のサインイン（外部ログイン「追加」時はSignInAsyncを使用する）
                            await SignInManager.SignInAsync(
                                user,
                                isPersistent: false);//,  // rememberMe は false 固定（外部ログインの場合）
                                                     //rememberBrowser: true); // rememberBrowser は true 固定

                            // セッションの初期化
                            this.InitSessionAfterlogin(this._idFederationAuthTime);

                            // オペレーション・トレース・ログ出力
                            Logging.MyOperationTrace(string.Format("{0}({1}) has signed in with a verified external account.", user.Id, user.UserName));

                            // 連携を始めた画面の ReturnUrl へ戻る（#294。無ければ Home）
                            return this.RedirectAfterIdFederation();
                        }
                        else
                        {
                            // 外部ログインの追加に失敗した場合

                            // 結果のエラー情報を追加
                            this.AddErrors(idResult);
                        }
                    }
                    else
                    {
                        // サインアップ済みでない → サインアップから行なう。
                        // If the user does not have an account, then prompt the user to create an account
                        // ユーザがアカウントを持っていない場合、アカウントを作成するようにユーザに促します。

                        // **上流の登録が作らないとした上流からは、初めての利用者を作らない**（#633。`create_users`）。
                        //   その上流の利用者は、事前に登録（ID の同期）しておき、上のメアドの結び付けでサインインする。
                        if (!AccountLink.MayCreateUserOnIdFederation(this._idFederationUpstream))
                        {
                            Logging.MyOperationTrace(string.Format(
                                "Rejected creating a user by an ID federation because the upstream ({0}) does not create users. (create_users)",
                                this._idFederationUpstream == null ? "" : this._idFederationUpstream.Key));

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
                        idResult = await UserManager.CreateAsync(user);

                        // **新しい鍵（iss, sub）で登録する**（#140）。
                        UserLoginInfo externalLoginInfo = new UserLoginInfo(idpIssuer, federationKey, idpIssuer);

                        // 結果の確認
                        if (idResult.Succeeded)
                        {
                            // ユーザの新規作成が成功した場合

                            // ロールに追加。
                            await this.UserManager.AddToRoleAsync(user, Const.Role_User);
                            await this.UserManager.AddToRoleAsync(user, Const.Role_Admin);

                            // 外部ログイン（ = idClaim）の追加
                            idResult = await UserManager.AddLoginAsync(user, externalLoginInfo);

                            // クレーム（emailClaim, nameClaim, etc.）の追加
                            if (idResult.Succeeded)
                            {
                                idResult = await UserManager.AddClaimAsync(user, emailClaim);
                                idResult = await UserManager.AddClaimAsync(user, nameClaim);
                                // 保存するクレームを足すなら、ここ
                                // ・・・
                                // ・・・
                                // ・・・
                            }

                            // 結果の確認
                            if (idResult.Succeeded)
                            {
                                // 外部ログインの追加に成功した場合 → サインイン

                                // SignInAsync、ExternalSignInAsync
                                // 通常のサインイン（外部ログイン「追加」時はSignInAsyncを使用する）
                                await SignInManager.SignInAsync(
                                   user: user,
                                   isPersistent: false);//,  // rememberMe は false 固定（外部ログインの場合）
                                                        //rememberBrowser: true); // rememberBrowser は true 固定

                                // セッションの初期化
                                this.InitSessionAfterlogin(this._idFederationAuthTime);

                                // オペレーション・トレース・ログ出力
                                Logging.MyOperationTrace(string.Format("{0}({1}) has signed up with a verified external account.", user.Id, user.UserName));

                                // 連携を始めた画面の ReturnUrl へ戻る（#294。無ければ Home）
                                return this.RedirectAfterIdFederation();
                            }
                            else
                            {
                                // 外部ログインの追加に失敗した場合

                                // 結果のエラー情報を追加
                                this.AddErrors(idResult);
                            }
                        }
                        else
                        {
                            // ユーザの新規作成が失敗した場合

                            // 結果のエラー情報を追加
                            this.AddErrors(idResult);
                        } // else処理済
                    } // else処理済
                } // else処理済

            }
            else
            {
                // クレーム情報（e-mail, name情報）を取得できなかった。
                //  **理由を残す**（#331）。**以前は、ここだけ理由が出ず、利用者の作成の失敗と区別できなかった。**
                Logging.MyOperationTrace(string.Format(
                    "The /userinfo of the ID federation had no email or sub. (email: {0}, sub: {1})",
                    LogSanitizer.Describe(email), LogSanitizer.Describe(name)));
            }

            // **ここに来た理由を残す**（#253）。
            //   **上で個別のトレースを出していれば、その次の行として出る**（経路の終わりを示す）。
            //   **出ていなければ、利用者の作成や外部ログインの追加に失敗している。**
            Logging.MyOperationTrace("The ID federation did not complete. (the error view was returned)");

            return View("Error");
        }

        #endregion

        #region SAML2

        /// <summary>SAML2 の ID 連携を始める（上流へ AuthnRequest を送る）</summary>
        /// <returns>ActionResult（上流の SSO へのリダイレクト）</returns>
        /// <remarks>
        /// **OIDC の ID 連携（`id_federation_signin`）と同じ位置づけ**である。
        ///
        /// | | |
        /// |---|---|
        /// | 宛先 | **メタデータの `SingleSignOnService`（HTTP-Redirect）** → `IdFederationSaml2RequestEndpoint`（#291） |
        /// | `Issuer` | **`http://` ＋ 上流に登録された `client_id`** — **上流はこれで SP を引く**（`CmnEndpoints.VerifySamlRequest`） |
        /// | `NameIDFormat` | **`EmailAddress`**（#286 の決め事）。**`NameID` をメアドとして受け取る** |
        /// | ACS URL | **入れない。** **上流が登録値（`redirect_uri_saml`）から解決する**（#276 の照合と食い違わせない） |
        /// | `RelayState` | **state を入れる。** 応答で照合する |
        ///
        /// **`IsPassive` は送らない**（#287 で OIDC の `prompt=none` を外したのと同じ理由）。
        /// **利用者が押している導線なので、上流が画面を出してよい。**
        ///
        /// **サインイン画面の入力値は使わない**（#286 の決め事）。
        /// **SAML に `login_hint` 相当は無く、独自の方法は作らないと決めてある。**
        /// </remarks>
        private async Task<ActionResult> StartIdFederationBySaml2(IdFederationUpstream upstream, string returnUrl)
        {
            // upstream には、ID連携の1件設定、n件設定の、いずれかの1件が入る。どちらも null なら、上流が引けない。
            if (upstream == null)
            {
                //  **指定された上流が引けない**（#292）。**理由を残す**（#253）。
                Logging.MyOperationTrace(
                    "The SAML2 ID federation has no usable upstream. (IdFederationUpstreams)");

                return View("Error");
            }

            //  **上流の SSO の口は、メタデータ → 設定の順で決める**（#291）。**メタデータが引けなければ、設定の値。**
            string ssoUrl = await SamlProviders.IdFederationSaml2Metadata.GetSsoUrlAsync(upstream);

            if (string.IsNullOrEmpty(ssoUrl))
            {
                // **宛先が分からなければ、送れない。** **理由を残す**（#253）。
                Logging.MyOperationTrace(
                    "The SAML2 ID federation has no SSO endpoint. (metadata and setting are both empty)");

                return View("Error");
            }

            // **RelayState に入れる state**（#140 と同じ 32 文字）。記号は入れない。
            string state = GetPassword.Generate(32, 0);

            // **要求の組み立ては `IdFederationSaml2Request` に 1 か所だけ置いてある**（#292。**両アプリに同文で置かない**）。
            // **署名鍵は、行に `signing_pfx_file_path` が在れば、その鍵**（無ければ共通設定。Open棟梁 #606 の口で渡している）。
            // **送り先（ssoUrl）を `Destination` に入れる**（署名した要求には要る。SAML Bindings §3.4.5.2。#391）。
            string id = "";
            string queryString = SamlProviders.IdFederationSaml2Request
                .CreateRedirectRequest(upstream, ssoUrl, state, out id,
                    // **再認証を求められていれば、上流にも求める**（#563。`ForceAuthn="true"`。SAML Core 3.4.1）。
                    this.MarkIdFederationReAuth().HasValue);

            this.SetIdFederationState(Const.IdFederationSaml2State, state);

            //  **どの上流へ送ったかを控える**（#292。ACS は 1 本）。
            this.SetIdFederationState(Const.IdFederationSaml2Upstream, upstream.Key);

            //  **連携を始めた画面の ReturnUrl を控える**（#294。OIDC 側と同じ）。
            this.SetIdFederationState(Const.IdFederationSigninReturnUrl, returnUrl ?? "");

            // **応答の InResponseTo と照合する**（#276 と同じ）。
            this.SetIdFederationState(Const.IdFederationSaml2RequestId, id);

            //  **控えた状態を、Cookie に書く**（#449）。
            this.SaveIdFederationState();

            // **上流の SSO の口がクエリを持っていれば & でつなぐ**（SAML Bindings §3.4.4.1。#393）。
            return Redirect(SamlProviders.CmnSaml2Response.AppendQuery(ssoUrl, queryString));
        }

        /// <summary>
        /// IDFederationAssertionConsumerService
        /// SAML2 の ID 連携で、上流のアサーションを受け取る口
        /// </summary>
        /// <param name="samlResponse">SAMLResponse</param>
        /// <param name="relayState">RelayState（送った state）</param>
        /// <param name="sigAlg">SigAlg（Redirect Binding のときだけ付く）</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **自己テストの ACS（`AssertionConsumerService`）とは別の口**である。
        ///
        /// | | |
        /// |---|---|
        /// | 自己テストの ACS | **`IsLockedDownTestEndpoints` で閉じる。** 結果を画面に出すだけ |
        /// | **この口** | **閉じない**（本番の導線）。**検証できたらサインインさせる** |
        ///
        /// **検証の本体は Open棟梁 の `SAML2Client.VerifyResponseWithReason`**（#286 / #294）。
        /// **自己テストと同じ本体に、上流の鍵と EntityID を渡す。**
        /// **鍵は、メタデータ → 設定の `.cer` の順で決める**（#291）。
        /// </remarks>
        // **受けるメソッドを明示する**（#602。CA5395）。上流の SAML2 の応答は、HTTP-Redirect（GET）か HTTP-POST（POST）の Binding で届く。
        //   **ASP.NET Core では、[HttpGet] と [HttpPost] を並べると両方を受ける**（CA5395 は AcceptVerbs を認めない）。
        [HttpGet]
        [HttpPost]
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5391:Use antiforgery tokens in ASP.NET Core MVC controllers", Justification = "上流の IdP から届く HTTP-POST の SAML2 の応答（SAML Bindings §3.5）。偽造防止のトークンは付けられない。署名・InResponseTo・RelayState で確かめる（#449・#533）。#602")]
        [AllowAnonymous]
        public async Task<ActionResult> IDFederationAssertionConsumerService(
            string samlResponse, string relayState, string sigAlg)
        {
            #region どの上流から戻ってきたか

            // **開始で控えた状態（RelayState と要求の ID）が無ければ断る**（#449）。
            //   **以前は、無ければ照合の値を空のまま検証に渡し、`RelayState`・`InResponseTo` の照合が効かなかった**
            //   （求めていない応答も受けた）。**この利用者のブラウザで始めた連携の応答だけを受ける**（SAML Profiles §4.1.4.3）。
            string state = this.GetIdFederationState(Const.IdFederationSaml2State);
            string requestId = this.GetIdFederationState(Const.IdFederationSaml2RequestId);

            if (string.IsNullOrEmpty(state) || string.IsNullOrEmpty(requestId))
            {
                Logging.MyOperationTrace(
                    "The SAML2 ID federation has no state of its start. (the state cookie is missing, expired or unreadable)");

                return View("Error");
            }

            // **開始処理が控えた鍵**で引く（ACS は 1 本）。
            IdFederationUpstream upstream = IdFederationUpstreams.GetOrDefault(
                this.GetIdFederationState(Const.IdFederationSaml2Upstream),
                IdFederationUpstream.Saml2);

            if (upstream == null)
            {
                // **設定が揃っていない。** **理由を残す**（#253 と同じ方針）。
                Logging.MyOperationTrace(
                    "The SAML2 ID federation has no usable upstream. (IdFederationUpstreams)");

                return View("Error");
            }

            //  **結び付けで、この上流から初めての利用者を作ってよいかを見る**（#633）。
            this._idFederationUpstream = upstream;

            #endregion

            #region 応答の検証

            bool isGet = (Request.Method.ToLower() == "get");
            string queryString = "";

            if (isGet)
            {
                // **Redirect Binding は、クエリ文字列そのものが署名の対象**である。
                //   **受け取ったままの値を使う**（#294。`Saml2Request` と net48 版の `RawUrl` に揃えた）。
                queryString = (Request.QueryString.Value ?? "").TrimStart('?');
            }

            //  上流の署名を検証する鍵（**全部集めて、順に試す**。#291 / #292）
            //    上流の値は n 件設定（IdFederationUpstreams の行・管理画面の行）から来る。
            //    **n 件設定が無いときだけ**、1 件設定（IdFederationSaml2* の単数キー）から組み立てる（下位互換。#292）。
            //
            //    | 順 | 鍵 | n 件設定 | 1 件設定 |
            //    |---|---|---|---|
            //    | 1 | 上流のメタデータの署名鍵（ロールオーバー中は 2 本以上並ぶ） | metadata_url | IdFederationSaml2MetadataUrl |
            //    | 2 | 上流の証明書（いつでも最後の受け皿） | cer_file_path | IdFederationSaml2CerFilePath |
            //
            //    **期待する Issuer（entityID）** は、n 件設定は issuer、1 件設定は IdFederationSaml2IssuerId（無ければ上流として使えない）。
            //    **SAML2 の署名には kid に当たるものが無く、選べない**ので、全部渡して試させる。
            //    **1 本も無ければ通さない**（NoKey で落ち、理由が下のログに残る）。
            //    **OIDC の「鍵を指定しない版」に当たる経路は無い。**
            //    **自分の /samlmetadata は、自分が IdP として署名鍵を広告する口**で、ここでは使わない。
            List<RSA> upstreamKeys =
                await SamlProviders.IdFederationSaml2Metadata.GetSigningKeysAsync(upstream);

            //  **POST Binding のときは、クエリ文字列を渡さない**（空なら POST として検証する）。
            SAML2VerifyResult result = SAML2Client.VerifyResponseWithReason(
                queryString, isGet ? null : samlResponse, upstreamKeys, upstream.Issuer, SamlProviders.IdFederationSaml2Request.IssuerOf(upstream),
                Config.IdFederationSaml2ResponseEndpoint, requestId, relayState, state, null);

            if (!result.IsValid)
            {
                //  **理由を残す**（#253 / #287 と同じ方針）。**理由は自分で組み立てた文言**なので、そのまま出してよい。
                //  **理由の名前（地域化しない）と要求の ID も残す**（E2E が、どの要求をどの理由で断ったかを読む。#631）。
                Logging.MyOperationTrace(SamlProviders.CmnSaml2Response.IdFederationNotAcceptedTrace(
                    "reason: " + SamlProviders.CmnSaml2Response.ReasonOf(
                        result, upstream.Issuer, SamlProviders.IdFederationSaml2Request.IssuerOf(upstream), Config.IdFederationSaml2ResponseEndpoint, requestId),
                    result.Reason.ToString(), requestId));

                return View("Error");
            }

            //  **検証に通った応答を、1 回だけ使わせる**（SAML Profiles §4.1.4.5。#533）。
            //    **以前は、開始の状態の Cookie をブラウザから消すだけで、写した Cookie と応答の組は、Cookie の期限まで何度でも通った。**
            //    **記録するのは、送った要求の ID**（部品が `InResponseTo` と照合した値。理由は `IdFederationSaml2Replay`）。
            //    **検証の後に記録する**（壊れた応答で記録を焼かせない）。**記録できないときも断る**（使い回しを止められない）。
            if (!SamlProviders.IdFederationSaml2Replay.TryUseOnce(requestId, result.NotOnOrAfter, DateTime.UtcNow))
            {
                Logging.MyOperationTrace(SamlProviders.CmnSaml2Response.IdFederationNotAcceptedTrace(
                    "the response was already used, or its use could not be recorded", "AlreadyUsed", requestId));

                return View("Error");
            }

            //  **サインインの auth_time を、上流の認証時刻（`AuthnInstant`）にする**（#563。SAML Core 2.7.2）。
            //    **再認証を求めたのに、上流が認証し直していなければ断る**（OWASP ASVS 5.0.0 6.8.4）。
            if (!this.DecideIdFederationAuthTime(IdFederationAuthTime.FromSaml2Response(result.Response), "SAML2"))
            {
                return View("Error");
            }

            if (0 < result.VerifiedKeyIndex)
            {
                //  **ロールオーバー中**（2 本目以降の鍵で通った。#292）。
                Logging.MyOperationTrace(string.Format(
                    "The SAML2 response was verified with key #{0}.", result.VerifiedKeyIndex + 1));
            }

            #endregion

            #region NameID・メアド・email_verified

            //  **連携キーは `NameID`**（上流の EntityID と組で使う）。
            //    **`Transient` は受けない**（#286）**毎回変わる値を連携キーにできない**（SAML Core 8.3.8）。
            if (string.IsNullOrEmpty(result.NameId)
                || result.NameIdFormat == SAML2Enum.NameIDFormat.Transient)
            {
                Logging.MyOperationTrace(string.Format(
                    "The SAML2 ID federation needs a stable NameID. (format: {0}, nameId: {1})",
                    LogSanitizer.Sanitize(result.NameIdFormat?.ToString()),
                    LogSanitizer.Describe(result.NameId)));

                return View("Error");
            }

            //  **メアドは、属性 → `NameID` の順で決める**（#286）。
            //    **属性（`mail`）が在れば、それを使う。**
            //    **`NameIDFormat` が `emailAddress` 以外でも利用者を作れる**ようになる
            //    （`Persistent` の `NameID` を返す上流）。
            //    **無ければ、`emailAddress` の `NameID` をメアドとして扱う。**
            string email = SAML2Attributes.GetEmail(result.Attributes);

            if (string.IsNullOrEmpty(email)
                && result.NameIdFormat == SAML2Enum.NameIDFormat.EmailAddress)
            {
                email = result.NameId;
            }

            if (string.IsNullOrEmpty(email))
            {
                //  **メアドが分からなければ、利用者を引けない**（鍵はメアド。#151）。
                //    **属性の数だけを出す**（値は出さない）。
                Logging.MyOperationTrace(string.Format(
                    "The SAML2 ID federation could not determine the email. "
                        + "(format: {0}, attributes: {1})",
                    LogSanitizer.Sanitize(result.NameIdFormat?.ToString()),
                    result.Attributes.Count));

                return View("Error");
            }

            //  **上流が「検証済み」と言っているか**（#286）。**属性（`email_verified`）が在れば、それに従う。**
            //    **無ければ、`emailAddress` の `NameID` だけを検証済みとして扱う**
            //    （**上流が署名して主張した主体の識別子**である。SAML Core 8.3.2）。
            //    **それ以外は空のまま** — **既存アカウントには結ばず**（`AccountLink`）、
            //    **新規に作る利用者の `EmailConfirmed` も false になる。**
            string emailVerified = SAML2Attributes.GetEmailVerified(result.Attributes);

            if (string.IsNullOrEmpty(emailVerified)
                && result.NameIdFormat == SAML2Enum.NameIDFormat.EmailAddress
                && email == result.NameId)
            {
                emailVerified = "true";
            }

            #endregion

            //  **ここから先は、利用者の結び付けとサインイン**（#286 で分けた。OIDC 側と同じ形）。
            return await this.SignInByIdFederationSaml2(
                result.Issuer, result.NameId, email, SAML2Attributes.GetUserName(result.Attributes), emailVerified);
        }

        /// <summary>検証できたアサーションで、利用者を結び付けてサインインする</summary>
        /// <param name="idpIssuer">上流の Issuer（EntityID）</param>
        /// <param name="federationKey">連携キー（`NameID`）</param>
        /// <param name="email">メアド（属性の `mail`、または `emailAddress` の `NameID`）</param>
        /// <param name="preferredUserName">属性の `uid`（新規作成時の名前に使う。無ければ空）</param>
        /// <param name="emailVerified">上流が言った `email_verified`（言っていなければ空）</param>
        /// <returns>ActionResultを非同期に返す</returns>
        /// <remarks>
        /// **OIDC の ID 連携と同じ形に揃えてある**（#286）。
        ///
        /// | | OIDC | SAML2 |
        /// |---|---|---|
        /// | 連携キー | `(id_token の iss, sub)` | **`(上流の EntityID, NameID)`** |
        /// | 利用者の鍵 | メアド | **メアド**（**属性 → `NameID`**） |
        /// | 新規作成時の名前 | `preferred_username` → メアドの `@` より前 | **属性の `uid`** → メアドの `@` より前 |
        /// | 検証済みのメアドか | 上流の `email_verified` | **属性の `email_verified`** → `emailAddress` の `NameID` |
        ///
        /// **3 つとも属性から受け取る**（Open棟梁 の `SAML2Attributes`）。
        /// **値を決めるのは、呼び出し側（ACS の口）である**（倒し方をそこに置いてある）。
        /// **このメソッドは、受け取った値で結び付けるだけ**で、OIDC 側と同じ形になる。
        /// </remarks>
        private async Task<ActionResult> SignInByIdFederationSaml2(
            string idpIssuer, string federationKey,
            string email, string preferredUserName, string emailVerified)
        {
            //  **戻り先は、先に読み出しておく**（#294）。**サインインの後のセッションの初期化（InitSessionAfterlogin）が、セッションを捨てる**ため。
            this._idFederationReturnUrl = this.GetIdFederationState(Const.IdFederationSigninReturnUrl);

            //  **同じ利用者（メアド）を、同時に作らない**（#294。`UserCreationLock`。プロセスの中だけ）。
            using (await UserCreationLock.AcquireAsync(email))
            {
                return await this.SignInByIdFederationSaml2Core(idpIssuer, federationKey, email, preferredUserName, emailVerified);
            }
        }

        /// <summary>SAML2 の ID 連携の結び付けの本体（ロックの中で呼ぶ）</summary>
        private async Task<ActionResult> SignInByIdFederationSaml2Core(
            string idpIssuer, string federationKey,
            string email, string preferredUserName, string emailVerified)
        {
            IdentityResult idResult = null;

            //  **新規に作るときの名前は、属性の `uid` → メアドの `@` より前**（#286）。
            //    **OIDC 側の `preferred_username` と同じ扱い**である。
            //    **鍵はメアド**なので、**名前がどちらになっても同じ利用者に結び付く。**
            //   **長さは、画面と同じ上限にそろえる**（#516）。収まる名前が無ければ null で、作るところで断る。
            string newUserName = UserIdentifier.NewUserNameFromExternal(preferredUserName, email);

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
            if (!UserIdentifier.IsWithinMaxLengthOfProviderKey(federationKey))
            {
                Logging.MyOperationTrace(string.Format(
                    "Rejected an external sign-in because the federation key is too long ({0} characters).", federationKey.Length));

                ViewBag.Reason = Resources.AccountViews.ExternalLoginValueTooLong;
                return View("ExternalLoginFailure");
            }

            // **ID 連携だけでサインインさせるドメインのメアドは、そのドメインを書いた上流からだけ受ける**（#639）。
            //   **上流が返したメアドで見る**（初めての利用者を作る・メアドで結び付く経路）。結び付いた利用者は、下で利用者の行のメアドでも見る。
            ActionResult refusedByDomain = this.RefuseIdFederationOnlyByOtherUpstream(email, null);

            if (refusedByDomain != null)
            {
                return refusedByDomain;
            }

            Claim nameClaim = new Claim(OAuth2AndOIDCConst.UrnSubjectClaim, federationKey);
            Claim emailClaim = new Claim(OAuth2AndOIDCConst.UrnEmailClaim, email);

            // 既存の外部ログインを確認する。**連携キー（EntityID, NameID）で引く**（#286。federationKey = NameID）
            ApplicationUser user = await UserManager.FindByLoginAsync(idpIssuer, federationKey);

            if (user != null)
            {
                // **結び付いた利用者の行のメアドでも見る**（上流が返すメアドが、利用者の行と違うことがある。#639）。
                ActionResult refusedLinkedByDomain = this.RefuseIdFederationOnlyByOtherUpstream(user.Email, user);

                if (refusedLinkedByDomain != null)
                {
                    return refusedLinkedByDomain;
                }

                // 既存の外部ログインがある場合。
                // **同じ種類の古いクレームを消してから足す**（#294）。
                idResult = await this.ReplaceClaimAsync(user, emailClaim);
                idResult = await this.ReplaceClaimAsync(user, nameClaim);
                // 保存するクレームを足すなら、ここ
                // ・・・
                // ・・・
                // ・・・

                AspNetId.SignInResult saml2SignIn = await SignInManager.ExternalLoginSignInAsync(
                    idpIssuer, federationKey,
                    isPersistent: false, bypassTwoFactor: false);

                //  **2FA を有効にした利用者は、MPAS の 2FA も通す**（#562。上流のサインインだけでは入れない）。
                if (saml2SignIn.RequiresTwoFactor)
                {
                    return this.RedirectToTwoFactorAfterExternalSignIn(idpIssuer, user, this._idFederationReturnUrl);
                }

                //  **サインインできていなければ、先へ進めない**（#294。ロックアウトなど）。
                if (!saml2SignIn.Succeeded)
                {
                    return this.ExternalSignInFailed(idpIssuer, user, saml2SignIn);
                }

                this.InitSessionAfterlogin(this._idFederationAuthTime);

                Logging.MyOperationTrace(string.Format(
                    "{0}({1}) has signed in with a SAML2 ID federation.", user.Id, user.UserName));

                return this.RedirectAfterIdFederation();
            }

            // サインアップ済みの可能性を探る。**鍵はメアド**（#151。OIDC 側と同じ）。
            user = await UserManager.FindByEmailAsync(email);

            if (user != null)
            {
                // サインアップ済み → 外部ログイン追加だけで済む。

                // **新しい鍵（iss, sub）で登録する**（#140）。
                UserLoginInfo externalLoginInfo = new UserLoginInfo(idpIssuer, federationKey, idpIssuer);

                AccountLinkCheck linkCheck = AccountLink.CheckLinkToExistingUser(emailVerified, user.EmailConfirmed);

                // **結び付ける先の利用者のメアドが未確認なら、結び付けない**（#642）。
                //   **未確認の利用者は、メアドの持ち主が作ったとは限らない**（サインアップは、確認の前にパスワードを決めさせる）。
                if (linkCheck == AccountLinkCheck.NeedsConfirmedLocalEmail)
                {
                    Logging.MyOperationTrace(string.Format(
                        "Rejected linking a SAML2 ID federation login to {0}({1}) "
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
                        "Rejected linking a SAML2 ID federation login to {0}({1}) "
                        + "because the assertion did not assert a verified email.",
                        user.Id, user.UserName));

                    ViewBag.Reason = Resources.AccountViews.ExternalLoginNeedsVerifiedEmail;

                    return View("ExternalLoginFailure");
                }

                // **2FA を有効にした利用者には、自動で結び付けない**（#562。2FA を通る前に、上流の利用者の行を残さない）。
                if (await this.RefusesAutoLinkForTwoFactorAsync(user, idpIssuer))
                {
                    return View("ExternalLoginFailure");
                }

                // 外部ログイン（ = UserLoginInfo ）の追加
                // **メアドで引いているので、メアドの一致は自明**（#151）。
                idResult = await UserManager.AddLoginAsync(user, externalLoginInfo);

                // クレーム（emailClaim, nameClaim, etc.）の追加
                if (idResult.Succeeded)
                {
                    idResult = await UserManager.AddClaimAsync(user, emailClaim);
                    idResult = await UserManager.AddClaimAsync(user, nameClaim);
                    // 保存するクレームを足すなら、ここ
                    // ・・・
                    // ・・・
                    // ・・・
                }

                if (idResult.Succeeded)
                {
                    // SignInAsync、ExternalSignInAsync
                    // 通常のサインイン（外部ログイン「追加」時は SignInAsync を使用する）。
                    await SignInManager.SignInAsync(user, isPersistent: false);

                    // セッションの初期化
                    this.InitSessionAfterlogin(this._idFederationAuthTime);

                    // オペレーション・トレース・ログ出力
                    Logging.MyOperationTrace(string.Format(
                        "{0}({1}) has signed in with a SAML2 ID federation.", user.Id, user.UserName));

                    // 連携を始めた画面の ReturnUrl へ戻る（#294。無ければ Home）
                    return this.RedirectAfterIdFederation();
                }
                else
                {
                    // 外部ログインの追加に失敗した場合

                    // 結果のエラー情報を追加
                    this.AddErrors(idResult);
                }
            }
            else
            {
                // サインアップ済みでない → サインアップから行なう。

                // **上流の登録が作らないとした上流からは、初めての利用者を作らない**（#633。`create_users`）。
                //   その上流の利用者は、事前に登録（ID の同期）しておき、上のメアドの結び付けでサインインする。
                if (!AccountLink.MayCreateUserOnIdFederation(this._idFederationUpstream))
                {
                    Logging.MyOperationTrace(string.Format(
                        "Rejected creating a user by an ID federation because the upstream ({0}) does not create users. (create_users)",
                        this._idFederationUpstream == null ? "" : this._idFederationUpstream.Key));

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
                idResult = await UserManager.CreateAsync(user);

                // **新しい鍵（iss, sub）で登録する**（#140）。
                UserLoginInfo externalLoginInfo = new UserLoginInfo(idpIssuer, federationKey, idpIssuer);

                // 結果の確認
                if (idResult.Succeeded)
                {
                    // ユーザの新規作成が成功した場合

                    // ロールに追加。
                    await this.UserManager.AddToRoleAsync(user, Const.Role_User);
                    await this.UserManager.AddToRoleAsync(user, Const.Role_Admin);

                    // 外部ログイン（ = idClaim）の追加
                    idResult = await UserManager.AddLoginAsync(user, externalLoginInfo);

                    // クレーム（emailClaim, nameClaim, etc.）の追加
                    if (idResult.Succeeded)
                    {
                        idResult = await UserManager.AddClaimAsync(user, emailClaim);
                        idResult = await UserManager.AddClaimAsync(user, nameClaim);
                        // 保存するクレームを足すなら、ここ
                        // ・・・
                        // ・・・
                        // ・・・
                    }

                    if (idResult.Succeeded)
                    {
                        // 外部ログインの追加に成功した場合 → サインイン

                        // SignInAsync、ExternalSignInAsync
                        // 通常のサインイン（外部ログイン「追加」時はSignInAsyncを使用する）
                        await SignInManager.SignInAsync(user, isPersistent: false);

                        // セッションの初期化
                        this.InitSessionAfterlogin(this._idFederationAuthTime);

                        // オペレーション・トレース・ログ出力
                        Logging.MyOperationTrace(string.Format(
                            "{0}({1}) has signed up with a SAML2 ID federation.",
                            user.Id, user.UserName));

                        // 連携を始めた画面の ReturnUrl へ戻る（#294。無ければ Home）
                        return this.RedirectAfterIdFederation();
                    }
                    else
                    {
                        // 外部ログインの追加に失敗した場合

                        // 結果のエラー情報を追加
                        this.AddErrors(idResult);
                    }
                }
                else
                {
                    // 結果のエラー情報を追加
                    this.AddErrors(idResult);
                }
            }

            // **ここに来た理由を残す**（#253 と同じ方針）。
            Logging.MyOperationTrace(
                "The SAML2 ID federation did not complete. (the error view was returned)");

            return View("Error");
        }

        #endregion

        #region 途中の状態（#449）

        /// <summary>開始で控える状態（`SaveIdFederationState` で Cookie に書く）</summary>
        private Dictionary<string, string> _idFederationStateToSave = null;

        /// <summary>戻りで読んだ状態（**1 つの要求で 1 回だけ Cookie から読む**）</summary>
        private Dictionary<string, string> _idFederationStateLoaded = null;

        /// <summary>開始で、状態を控える（まだ書かない）</summary>
        /// <param name="key">鍵（`Const.IdFederation*`）</param>
        /// <param name="value">値</param>
        /// <remarks>
        /// **以前はセッションに入れていた。** **上流が別のサイトにあると、戻り（別のサイトからの POST）で
        /// セッションの Cookie（`SameSite=Strict`）が送られず、読めなかった**（#449）。
        /// </remarks>
        private void SetIdFederationState(string key, string value)
        {
            if (this._idFederationStateToSave == null)
            {
                this._idFederationStateToSave = new Dictionary<string, string>();
            }

            this._idFederationStateToSave[key] = value ?? "";
        }

        /// <summary>開始で控えた状態を、Cookie に書く（上流へ送る直前に 1 回）</summary>
        /// <remarks>
        /// **`SameSite=None; Secure`** で書く（**上流からの戻りは、別のサイトからの POST**）。
        /// **前の連携の状態は上書きする**（同時に進められる連携は 1 つ。セッションのときと同じ）。
        /// </remarks>
        private void SaveIdFederationState()
        {
            DateTime now = DateTime.UtcNow;

            Response.Cookies.Append(
                Config.IdFederationStateCookieName,
                IdFederationStateCookie.Protect(
                    this._idFederationStateToSave ?? new Dictionary<string, string>(), now),
                this.IdFederationStateCookieOptions(now.Add(IdFederationStateCookie.Lifetime)));
        }

        /// <summary>戻りで、開始で控えた状態を読む</summary>
        /// <param name="key">鍵（`Const.IdFederation*`）</param>
        /// <returns>値（**Cookie が無い・開けない・期限切れなら null**）</returns>
        /// <remarks>
        /// **最初に読んだときに Cookie を消す**（**1 回だけ使う**。以前の「誤動作防止」で空にしていたのと同じ）。
        /// </remarks>
        private string GetIdFederationState(string key)
        {
            if (this._idFederationStateLoaded == null)
            {
                this._idFederationStateLoaded = IdFederationStateCookie.Unprotect(
                    Request.Cookies[Config.IdFederationStateCookieName], DateTime.UtcNow)
                    ?? new Dictionary<string, string>();

                Response.Cookies.Delete(
                    Config.IdFederationStateCookieName,
                    this.IdFederationStateCookieOptions(null));
            }

            string value = null;

            return this._idFederationStateLoaded.TryGetValue(key, out value) ? value : null;
        }

        /// <summary>状態の Cookie の属性</summary>
        /// <param name="expires">期限（消すときは null）</param>
        /// <returns>CookieOptions</returns>
        private CookieOptions IdFederationStateCookieOptions(DateTime? expires)
        {
            return new CookieOptions()
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.None,
                Path = "/",
                Expires = expires.HasValue ? new DateTimeOffset(expires.Value) : (DateTimeOffset?)null
            };
        }

        #endregion

        #region 戻り先（#294）

        /// <summary>ID 連携を始めた画面の ReturnUrl（結び付けの前に、途中の状態から読み出しておく）</summary>
        private string _idFederationReturnUrl = null;

        /// <summary>戻りを受けた上流の登録（結び付けで、初めての利用者を作ってよいかを見る。#633）</summary>
        private IdFederationUpstream _idFederationUpstream = null;

        /// <summary>
        /// ID 連携だけでサインインさせるドメインのメアドを、そのドメインを書いていない上流から受けたら断る（#639）
        /// </summary>
        /// <param name="email">メアド（上流が返した値か、結び付いた利用者の行の値）</param>
        /// <param name="user">結び付いた利用者（まだ分からなければ null。ログに出すだけ）</param>
        /// <returns>断るなら理由の画面、受けるなら null</returns>
        /// <remarks>
        /// **上流の側の認証（2FA・無効化）を、同じメアドを名乗れるほかの上流で越えさせない**（`AccountLink.MaySignInByIdFederation`）。
        /// **ドメインがどの上流の `email_domains` にも入らなければ、何もしない**（以前と同じ）。
        /// </remarks>
        private ActionResult RefuseIdFederationOnlyByOtherUpstream(string email, ApplicationUser user)
        {
            if (AccountLink.MaySignInByIdFederation(email, this._idFederationUpstream))
            {
                return null;
            }

            Logging.MyOperationTrace(string.Format(
                "Rejected an ID federation sign-in {0}by the upstream ({1}) because the domain of the e-mail address signs in only by an ID federation with other upstreams. (email_domains)",
                user == null ? "" : string.Format("of {0}({1}) ", user.Id, user.UserName),
                this._idFederationUpstream == null ? "" : this._idFederationUpstream.Key));

            ViewBag.Reason = Resources.AccountViews.SignInOnlyByIdFederation;
            return View("ExternalLoginFailure");
        }

        /// <summary>サインインの auth_time にする、上流の認証時刻（`DecideIdFederationAuthTime` が決める。無ければ今。#563）</summary>
        private DateTime? _idFederationAuthTime = null;

        /// <summary>再認証を求められているなら、その時刻を ID 連携の途中の状態に控える（#563）</summary>
        /// <returns>再認証を求めた時刻（求められていなければ null）</returns>
        /// <remarks>
        /// **認可エンドポイント（`prompt=login`・`max_age`）と SAML2 の IdP の役（`ForceAuthn`）が残す、再認証の印を読む。**
        /// **以前は、ID 連携を選ぶと、上流へ再認証を伝えず、上流のセッションのまま入れた。**
        /// </remarks>
        private DateTime? MarkIdFederationReAuth()
        {
            //  **古い印は見ない**（認可エンドポイントが印を有効とみなす長さと同じ）。
            DateTime? askedAt = IdFederationAuthTime.FreshReAuthAskedAt(
                AuthTimeCookie.UnprotectReAuthenticatedAtOfAnyRequest(this.ReadCookie(Config.ReAuthenticatedAtCookieName)),
                DateTime.UtcNow);

            if (askedAt.HasValue)
            {
                this.SetIdFederationState(Const.IdFederationReAuthAskedAt,
                    askedAt.Value.ToString("o", System.Globalization.CultureInfo.InvariantCulture));
            }

            return askedAt;
        }

        /// <summary>上流の認証時刻で、サインインの auth_time を決める（#563）</summary>
        /// <param name="upstreamAuthTime">上流の認証時刻（OIDC の auth_time・SAML2 の AuthnInstant。無ければ null）</param>
        /// <param name="protocol">ログに出す名前</param>
        /// <returns>サインインを続けるなら true（断るなら false。理由はログに残す）</returns>
        /// <remarks>決め方は `IdFederationAuthTime`（人の判断）。</remarks>
        private bool DecideIdFederationAuthTime(DateTime? upstreamAuthTime, string protocol)
        {
            DateTime? askedAt = IdFederationAuthTime.ParseXsDateTime(
                this.GetIdFederationState(Const.IdFederationReAuthAskedAt));

            IdFederationAuthTime.Decision decision = IdFederationAuthTime.Decide(
                upstreamAuthTime, askedAt, DateTime.UtcNow, out DateTime authTime);

            //  **決めた結果を残す**（上流が認証時刻を返したか。時刻は利用者を特定しない）。
            Logging.MyOperationTrace(string.Format(
                "The {0} ID federation decided the auth_time. (decision: {1}, upstream: {2}, re-authentication asked at: {3})",
                protocol, decision,
                upstreamAuthTime.HasValue ? upstreamAuthTime.Value.ToString("o", System.Globalization.CultureInfo.InvariantCulture) : "none",
                askedAt.HasValue ? askedAt.Value.ToString("o", System.Globalization.CultureInfo.InvariantCulture) : "none"));

            switch (decision)
            {
                case IdFederationAuthTime.Decision.UseUpstream:
                case IdFederationAuthTime.Decision.UseNow:
                    this._idFederationAuthTime = authTime;
                    return true;

                default:
                    Logging.MyOperationTrace(string.Format(
                        "The {0} ID federation was not accepted because the upstream did not re-authenticate the user. ({1})",
                        protocol, decision));
                    return false;
            }
        }

        /// <summary>ID 連携でサインインした後、連携を始めた画面の ReturnUrl へ戻す</summary>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **以前は常に Home へ戻していた**（`RedirectToLocal(絶対 URL)` はローカルと判定されず、Home になる）。
        /// **認可要求の途中で ID 連携を使うと、RP への認可が続かなかった。**
        /// **ローカルの URL でなければ Home**（`RedirectToLocal`。オープン リダイレクタにしない）。
        /// </remarks>
        private ActionResult RedirectAfterIdFederation()
        {
            return RedirectToLocal(this._idFederationReturnUrl);
        }

        #endregion
    }
}
