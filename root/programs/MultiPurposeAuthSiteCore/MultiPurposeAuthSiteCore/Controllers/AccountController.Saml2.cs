//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：AccountController
//* クラス日本語名  ：AccountのController（テンプレート）の SAML2 の口
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/25  玄人 幸道         新規（AccountController.cs から partial に分割。#294）
//*  2026/10/28  玄人 幸道         自己テストの ACS（AssertionConsumerService）を SelfTest.cs へ移した（#294）
//*  2026/10/29  玄人 幸道         Redirect Binding の署名の対象を、受け取ったままのクエリにした（#294）
//*  2026/11/16  玄人 幸道         Destination が合わない要求を、エラー画面で捨てるようにした（#392）
//*  2026/11/17  玄人 幸道         Redirect Binding の応答を、ACS URL のクエリに足す形でつなぐ（SAML Bindings §3.4.4.1。#393）
//*  2026/11/30  玄人 幸道         SAML2 の応答を HTTP-POST だけで返すようにした（Redirect の分岐を外した。SAML Profiles §4.1.2 の手順 5。#445）
//*  2026/11/30  玄人 幸道         未サインインの POST の要求を、確かめてから Cookie に預け、サインインの後に続ける（#448）
//*  2026/12/03  玄人 幸道         預けた POST の要求の後、サインインの画面ではなく続きの口へ送る（SP のサイトからの POST に認証 Cookie が付かず、SSO が効かなかった。#456）
//**********************************************************************************

/*
 * SAML2 の IdP としての口
 * （AuthnRequest の受け付けと検証、SAMLResponse の作成）
 * を担うAccountControllerの一部
 * （自己テストの SP 側の受け口（AssertionConsumerService）は、SelfTest.cs に在る）
*/

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.IdP;
using Saml = MultiPurposeAuthSite.SamlProviders;

using System;
using System.Xml;
using System.Threading.Tasks;
using System.Security.Claims;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Log;

namespace MultiPurposeAuthSite.Controllers
{
    // **AccountController の SAML2 の口**（partial。本体は AccountController.cs）
    public partial class AccountController
    {
        /// <summary>Saml2Request</summary>
        /// <param name="samlRequest">string</param>
        /// <param name="relayState">string</param>
        /// <param name="sigAlg">string</param>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **未サインインの扱い**（#448）。**以前はクラスの `[Authorize]` に任せていた**ので、
        /// **HTTP-POST Binding の要求（本文に在る）は、サインインの後に消えていた**（戻り先はパスとクエリだけ）。
        ///
        /// | 要求 | 未サインイン | サインイン済み |
        /// |---|---|---|
        /// | GET（HTTP-Redirect Binding） | **サインインへ**（従来どおり。要求はクエリに在るので、戻り先に残る） | 応答する |
        /// | POST（HTTP-POST Binding） | **確かめて（署名・`Destination`）、通れば Cookie に預けて続きの口へ**（#456。SP のサイトからの POST には認証 Cookie が付かないので、サインイン済みでもここに来る）。通らなければ、従来どおりエラーの応答 | 応答する |
        /// | GET の続きの口（`?saml2_resume=1`） | サインインへ（預けた要求は残る） | **預けた要求を 1 回だけ引き出し、POST の要求として確かめ直して応答する** |
        /// </remarks>
        [AllowAnonymous]
        public async Task<ActionResult> Saml2Request(string samlRequest, string relayState, string sigAlg)
        {
            bool verified = false;

            string queryString = "";

            XmlDocument samlRequest2 = null;
            XmlNamespaceManager samlNsMgr = null;

            string iss = "";
            string id = "";
            bool discard = false;

            // Cookie認証チケットからClaimsPrincipalを取得しておく。
            AuthenticateResult ticket = await HttpContext.AuthenticateAsync();
            ClaimsPrincipal principal = (ticket != null && ticket.Succeeded) ? ticket.Principal : null;
            bool signedIn = principal != null && principal.Identity != null && principal.Identity.IsAuthenticated;

            bool isPost = (Request.Method.ToLower() == "post");
            bool isResume = !isPost && Request.Query.ContainsKey(Const.Saml2Resume);

            if (!signedIn && !isPost)
            {
                //  **GET（Redirect Binding・続きの口）は、従来どおりサインインへ**（#448。以前のクラスの `[Authorize]` と同じ）。
                return Challenge();
            }

            if (isResume)
            {
                //  **預けた POST の要求で続ける**（#448）。**1 回だけ読み、消す。**
                if (!this.TakeSaml2PendingRequest(out samlRequest, out relayState))
                {
                    Logging.MyOperationTrace(
                        "The pending SAML2 request was not found. (the cookie is missing, expired or unreadable)");

                    return View("Error");
                }

                isPost = true;
            }

            // ClaimsIdentityを生成（**未サインインなら空**。エラーの応答だけに使う。#448）
            ClaimsIdentity identity = new ClaimsIdentity(
                (principal != null) ? principal.Claims : new Claim[0],
                 OAuth2AndOIDCConst.Bearer, ClaimsIdentity.DefaultNameClaimType, ClaimsIdentity.DefaultRoleClaimType);

            SAML2Enum.StatusCode statusCode = SAML2Enum.StatusCode.Success;

            try
            {
                if (!isPost)
                {
                    // DecodeRedirect
                    //   **署名の対象は、受け取ったままのクエリ**（#294。SAML Bindings 3.4.4.1）。
                    //   以前は `GetEncodedUrl()`（組み直した URL）から取っていたので、
                    //   SP の符号化（`%2f` / `%2F` など）と違うと、署名の検証に失敗し得た（net48 版は RawUrl）。
                    queryString = (Request.QueryString.Value ?? "").TrimStart('?');

                    // VerifySamlRequest（展開と読み込みも行う）
                    verified = Saml.CmnEndpoints.VerifySamlRequest(
                        queryString, "", out iss, out id, out samlRequest2, out discard);
                }
                else
                {
                    // VerifySamlRequest（展開と読み込みも行う）
                    verified = Saml.CmnEndpoints.VerifySamlRequest(
                        "", samlRequest, out iss, out id, out samlRequest2, out discard);
                }

                // **Destination が合わない要求は捨てる**（SP へ応答を返さない。SAML Core 3.2.1。#392）。
                //   理由は VerifySamlRequest がログに残している。
                if (discard)
                {
                    return View("Error");
                }

                // XmlNamespaceManager（応答の組み立てで、要求の ACS URL などを読む）
                if (samlRequest2 != null)
                {
                    samlNsMgr = SAML2Bindings.CreateNamespaceManager(samlRequest2);
                }

                // レスポンス生成
                if (verified)
                {
                    //  **未サインインの POST の要求は、預けてサインインへ**（#448）。
                    if (!signedIn)
                    {
                        return this.PendSaml2Request(samlRequest, relayState);
                    }

                    // Assertion > AttributeStatement > Attribute > AttributeValueに
                    // クレームを足すなら、ココで、identity.Claimsに値を詰めたりする。

                    return this.CreateSaml2Response(
                        identity, statusCode, iss, relayState, id, samlRequest2, samlNsMgr);
                }
                else
                {
                    // Error Response
                    Logging.MyOperationTrace(string.Format(
                        Resources.Diagnostics.LogSaml2RequestNotVerified, LogSanitizer.Sanitize(iss)));
                    statusCode = SAML2Enum.StatusCode.Requester;
                }
            }
            catch (Exception ex)
            {
                // Error Response
                Logging.MyOperationTrace(string.Format(Resources.Diagnostics.LogSaml2RequestFailed,
                    LogSanitizer.Sanitize(iss), LogSanitizer.Sanitize(ex.Message, Const.LogDetailMaxLength)));
                statusCode = SAML2Enum.StatusCode.Responder;
            }

            // Error Response
            try
            {
                return this.CreateSaml2Response(
                    identity, statusCode, iss, relayState, id, samlRequest2, samlNsMgr);
            }
            catch (Exception ex)
            {
                Logging.MyOperationTrace(string.Format(
                    Resources.Diagnostics.LogSaml2ErrorResponseFailed, LogSanitizer.Sanitize(ex.Message, Const.LogDetailMaxLength)));

                // **iss などが取れていないと返せない。**
                //   **MVC のアクションから null を返すと 500 になる**（#276）。
                return View("Error");
            }
        }

        #region サインインを待つ POST の要求（#448）

        /// <summary>確かめた POST の要求を Cookie に預け、サインインの画面へ送る（戻り先は続きの口）</summary>
        /// <param name="samlRequest">`SAMLRequest`（POST で受けたもの）</param>
        /// <param name="relayState">`RelayState`</param>
        /// <returns>ActionResult（サインインの画面へのリダイレクト。預けられなければエラー画面）</returns>
        private ActionResult PendSaml2Request(string samlRequest, string relayState)
        {
            DateTime now = DateTime.UtcNow;

            string value = Saml2PendingRequestCookie.Protect(samlRequest, relayState, now);

            if (value == null)
            {
                //  **Cookie に入らない**（大きすぎる）。**理由を残す。**
                Logging.MyOperationTrace(
                    "The SAML2 request sent by POST could not be kept until sign-in. (too large for a cookie)");

                return View("Error");
            }

            Response.Cookies.Append(Config.Saml2PendingRequestCookieName, value,
                this.Saml2PendingRequestCookieOptions(now.Add(Saml2PendingRequestCookie.Lifetime)));

            //  **戻り先は、預けた要求で続ける口**（ローカルの URL。サインインの画面が `RedirectToLocal` で戻す）。
            //  **アプリの基底のパス（PathBase）を付ける**（`~` から組む）。
            string resume = Url.Content("~" + Config.Saml2RequestEndpoint) + "?" + Const.Saml2Resume + "=1";

            //  **サインインの画面ではなく、続きの口（GET）へ送る**（#456）。**SP のサイトからの POST には、認証 Cookie（`SameSite=Lax`）が付かない**ので、
            //  **サインイン済みでも未サインインに見える。** 続きの口へのトップレベルの GET には付くので、サインイン済みなら、パスワードを求めずに応答する。
            //  **未サインインなら、続きの口がサインインへ送る**（戻り先は続きの口。#448 と同じ）。**以前はサインインの画面へ直に送り、net10.0 版は毎回パスワードを求めた。**
            return Redirect(resume);
        }

        /// <summary>預けた POST の要求を引き出す（1 回だけ。読んだら消す）</summary>
        /// <param name="samlRequest">`SAMLRequest`</param>
        /// <param name="relayState">`RelayState`</param>
        /// <returns>引き出せたか</returns>
        private bool TakeSaml2PendingRequest(out string samlRequest, out string relayState)
        {
            bool found = Saml2PendingRequestCookie.Unprotect(
                Request.Cookies[Config.Saml2PendingRequestCookieName], DateTime.UtcNow,
                out samlRequest, out relayState);

            Response.Cookies.Delete(Config.Saml2PendingRequestCookieName,
                this.Saml2PendingRequestCookieOptions(null));

            return found;
        }

        /// <summary>預けた要求の Cookie の属性</summary>
        /// <param name="expires">期限（消すときは null）</param>
        /// <returns>CookieOptions</returns>
        /// <remarks>
        /// **`SameSite=None; Secure`**（**書くのは、SP のサイトから始まった POST への応答**である。ID 連携の状態の Cookie と同じ。#449）。
        /// </remarks>
        private CookieOptions Saml2PendingRequestCookieOptions(DateTime? expires)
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

        /// <summary>SAML2 の応答を返す（#276）</summary>
        /// <param name="identity">ClaimsIdentity</param>
        /// <param name="statusCode">SAML2Enum.StatusCode</param>
        /// <param name="iss">Request の Issuer</param>
        /// <param name="relayState">RelayState</param>
        /// <param name="inResponseTo">Request の ID</param>
        /// <param name="samlRequest">XmlDocument（読めていなければ null）</param>
        /// <param name="samlNsMgr">XmlNamespaceManager（同上）</param>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **応答を組み立てて返すところを 1 本にまとめた**（#276）。
        ///
        /// **`CreateSamlResponse` は 2 通りを返す**（#445 で `HttpRedirect` を返さなくなった）。
        ///
        /// | 戻り値 | 意味 | 返し方 |
        /// |---|---|---|
        /// | `HttpPost` | POST Binding で返す | 自動送信フォーム |
        /// | **`null`** | **応答を返す先が決まらない** | **エラー画面** |
        ///
        /// **`null` を POST 側に落とすと、`action` も `SAMLResponse` も空の
        /// 自動送信フォームが返る**ので、3 通りに分ける。
        /// </remarks>
        private ActionResult CreateSaml2Response(
            ClaimsIdentity identity, SAML2Enum.StatusCode statusCode,
            string iss, string relayState, string inResponseTo,
            XmlDocument samlRequest, XmlNamespaceManager samlNsMgr)
        {
            string rtnUrl = "";
            string samlResponse = "";
            string queryString = "";

            SAML2Enum.ProtocolBinding? protocolBinding = Saml.CmnEndpoints.CreateSamlResponse(
                identity, SAML2Enum.AuthnContextClassRef.PasswordProtectedTransport, statusCode,
                iss, relayState, inResponseTo,
                out rtnUrl, out samlResponse, out queryString, samlRequest, samlNsMgr);

            //  **応答は HTTP-POST だけ**（SAML Profiles §4.1.2 の手順 5。#445）。**以前は HTTP-Redirect でも返していた。**
            if (protocolBinding == SAML2Enum.ProtocolBinding.HttpPost)
            {
                // Post
                ViewData["RelayState"] = relayState;
                ViewData["SAMLResponse"] = samlResponse;
                ViewData["Action"] = rtnUrl;

                return View("PostBinding");
            }

            // **応答を返す先が決まらない**（ACS URL が事前登録されていない）。
            //   **要求に書かれた URL へは返さない**（SAML Core 3.2.1）。
            return View("Error");
        }
    }
}
