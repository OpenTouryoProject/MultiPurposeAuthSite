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
//*  2026/12/13  玄人 幸道         ForceAuthn="true" の要求では、この要求の再認証の印が無ければ、印を残してサインアウトし、サインインし直させてから応答する（prompt=login と同じ。SAML Core 3.4.1。#535）
//*  2026/12/13  玄人 幸道         IsPassive="true" の要求で、画面を出さずに認証できない（未サインイン・ForceAuthn も付いている）なら、サインインへ送らずにエラーの応答（Responder）を返す（SAML Core 3.4.1。#536）
//*  2026/12/13  玄人 幸道         画面を出さずに認証できない IsPassive の要求のエラーの応答に、2 段目の状態コード NoPassive を入れる（SAML Core 3.2.2.2。OpenTouryo#794。#539）
//*  2026/12/29  玄人 幸道         受けるメソッドを GET と POST に明示した（.NET のコード分析の CA5395。#602）
//*  2026/12/31  玄人 幸道         読めない要求（要求の XML が無い）は、例外を起こさずにエラー画面にし、指紋の付いた操作ログの行を書くようにした（#636）
//*  2026/12/31  玄人 幸道         要求を確かめる・エラー応答を作る catch で、例外の種類とスタックも操作ログに残すようにした（Logging.ExceptionSummary。#637）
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
using System.Collections.Generic;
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
        // **受けるメソッドを明示する**（#602。CA5395）。SP の要求は、HTTP-Redirect（GET）か HTTP-POST（POST）の Binding で届く。
        //   **ASP.NET Core では、[HttpGet] と [HttpPost] を並べると両方を受ける**（CA5395 は AcceptVerbs を認めない）。
        [HttpGet]
        [HttpPost]
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5391:Use antiforgery tokens in ASP.NET Core MVC controllers", Justification = "SP から届く HTTP-POST の SAML2 の要求（SAML Bindings §3.5）。偽造防止のトークンは付けられない。#602")]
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

            //  **ブラウザのトップレベルの GET（Redirect Binding・続きの口）か**。**認証 Cookie が付く**ので、未サインインなら本当に未サインイン（#456）。
            bool topLevelGet = !isPost;

            if (!signedIn && !isPost)
            {
                //  **GET（Redirect Binding・続きの口）は、従来どおりサインインへ**（#448。以前のクラスの `[Authorize]` と同じ）。
                //  **ForceAuthn の要求なら、サインインへ送る前に印を残す**（#535。サインインの後に、もう一度サインアウトさせないため）。
                //  **IsPassive="true" の要求は、サインインへ送らない**（#536。画面を出してはならない）。**下で確かめ直して、エラーの応答を返す。**
                if (!this.PeekSaml2RequestBeforeSignIn(isResume, samlRequest, relayState))
                {
                    return Challenge();
                }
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
                    //    **ForceAuthn の印は、ここでは残さない**（#535）。**SP のサイトからの POST には認証 Cookie が付かない**ので、
                    //    **サインイン済みかどうかが分からない**（#456）。**続きの口（GET）で、Cookie を見て決める。**
                    if (!signedIn && !topLevelGet)
                    {
                        return this.PendSaml2Request(samlRequest, relayState);
                    }

                    //  **IsPassive="true"**（#536。SAML Core 3.4.1：IdP もブラウザも、画面を出して利用者とやり取りしてはならない）。
                    //    **画面を出さずに認証できないなら、エラーの応答を返し、Assertion を入れない**（3.4.1.4）。当たるのは次の 2 つ。
                    //    - **未サインイン**（トップレベルの GET。サインインの画面へ送らない。**以前はサインインへ送っていた**）
                    //    - **ForceAuthn="true" も付いている**（直に認証し直すには画面が要る。**サインイン済みでも断る**。#536 で決めた）
                    //    **状態コードは Responder、2 段目は NoPassive**（3.2.2.2。**#536 では、Open棟梁 の部品が書けず Responder だけだった**。OpenTouryo#794。#539）。
                    bool passive = Saml.CmnEndpoints.IsPassive(samlRequest2);

                    if (!signedIn && !passive)
                    {
                        //  **ここへは来ない**（IsPassive でない未サインインの GET は、上でサインインへ送っている）。
                        return Challenge();
                    }

                    if (passive && (!signedIn || Saml.CmnEndpoints.IsForceAuthn(samlRequest2)))
                    {
                        Logging.MyOperationTrace(string.Format(
                            "The SAML2 request asked for passive authentication (IsPassive), but the presenter cannot be authenticated passively. (issuer: {0}, signed in: {1}, ForceAuthn: {2})",
                            LogSanitizer.Sanitize(iss), signedIn, Saml.CmnEndpoints.IsForceAuthn(samlRequest2)));

                        return this.CreateSaml2Response(
                            identity, SAML2Enum.StatusCode.Responder, iss, relayState, id, samlRequest2, samlNsMgr,
                            SAML2Enum.SecondLevelStatusCode.NoPassive);
                    }

                    //  **ForceAuthn="true"**（#535。SAML Core 3.4.1：前のセキュリティ コンテキストに頼らず、利用者を直に認証する）。
                    //    **OIDC の prompt=login と同じく、この要求の印が無ければ、印を残してサインアウトし、サインインし直させる**（#535 で決めた）。
                    //    **印は、この要求（SAMLRequest と RelayState）に結び付ける**（別の要求の ForceAuthn には効かない）。
                    //    **以前は読んでおらず、今のセッションのまま Assertion を返していた。**
                    //    **IsPassive="true" も付いた要求は、上で断っている**（#536）。
                    if (Saml.CmnEndpoints.IsForceAuthn(samlRequest2))
                    {
                        string reAuthKey = AccountController.Saml2ReAuthRequestKey(samlRequest, relayState);

                        if (!this.HasSaml2ReAuthMark(reAuthKey))
                        {
                            return await this.SignOutForSaml2ReAuthenticationAsync(isPost, samlRequest, relayState, reAuthKey);
                        }

                        //  **印は一度きり**（応答を返すので落とす）。
                        this.DeleteCookie(Config.ReAuthenticatedAtCookieName);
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
                    LogSanitizer.Sanitize(iss), Logging.ExceptionSummary(ex)));
                statusCode = SAML2Enum.StatusCode.Responder;
            }

            //  **読めない要求**（展開・解析できない。要求の XML か、それを読む名前空間の表が無い）は、**応答を返す先が決まらない**ので、SP へ応答を返さず、エラー画面にする。
            //    **以前は、要求の XML が無いまま応答を作り、`NullReferenceException` を下の `catch` で受けてエラー画面にしていた**ので、
            //    操作ログの「エラー応答を作れなかった」と見分けられなかった（#636）。**行は受けた値の指紋で引ける**（E2E が読む）。
            if (samlRequest2 == null || samlNsMgr == null)
            {
                Logging.MyOperationTrace(Saml.CmnEndpoints.UnreadableRequestTrace(samlRequest));
                return View("Error");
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
                    Resources.Diagnostics.LogSaml2ErrorResponseFailed, Logging.ExceptionSummary(ex)));

                // **iss などが取れていないと返せない。**
                //   **MVC のアクションから null を返すと 500 になる**（#276）。
                return View("Error");
            }
        }

        #region ForceAuthn の再認証（#535）

        /// <summary>ForceAuthn の再認証の印を、この要求に結び付ける指紋</summary>
        /// <param name="samlRequest">`SAMLRequest`（Redirect はクエリの値、POST は本文の値。符号化を戻したもの）</param>
        /// <param name="relayState">`RelayState`</param>
        /// <returns>指紋</returns>
        /// <remarks>
        /// **OIDC の再認証の印と同じ Cookie と包み方**（`AuthTimeCookie`）。**指紋の元だけが違う**（認可要求のクエリではなく、SAML の要求）。
        /// **署名（Redirect の `Signature`）は入れない**（要求の中身が同じなら、同じ要求とみなす）。
        /// </remarks>
        private static string Saml2ReAuthRequestKey(string samlRequest, string relayState)
        {
            return AuthTimeCookie.RequestKey(new List<KeyValuePair<string, string>>()
            {
                new KeyValuePair<string, string>("SAMLRequest", samlRequest ?? ""),
                new KeyValuePair<string, string>("RelayState", relayState ?? "")
            });
        }

        /// <summary>この要求の再認証の印が在るか</summary>
        /// <param name="reAuthKey">指紋</param>
        /// <returns>在るか</returns>
        /// <remarks>
        /// **印を残すのは、利用者がサインアウトしていると分かっているときだけ**（こちらでサインアウトさせたか、未サインインの GET）。
        /// **印が在って、なおサインインしているなら、その間にサインインし直している**（OIDC の印と同じ考え。`CmnEndpoints.CheckAuthTime`）。
        /// </remarks>
        private bool HasSaml2ReAuthMark(string reAuthKey)
        {
            return !string.IsNullOrEmpty(AuthTimeCookie.UnprotectReAuthenticatedAt(
                this.ReadCookie(Config.ReAuthenticatedAtCookieName), reAuthKey));
        }

        /// <summary>この要求の再認証の印を残す</summary>
        /// <param name="reAuthKey">指紋</param>
        private void SetSaml2ReAuthMark(string reAuthKey)
        {
            this.SetCookie(Config.ReAuthenticatedAtCookieName,
                AuthTimeCookie.ProtectReAuthenticatedAt(DateTime.UtcNow, reAuthKey));
        }

        /// <summary>未サインインの GET で、要求を確かめて読み、IsPassive の要求か答える。ForceAuthn の要求なら、サインインへ送る前に印を残す</summary>
        /// <param name="isResume">続きの口か（預けた POST の要求を、消さずに読む）</param>
        /// <param name="samlRequest">`SAMLRequest`（Redirect のクエリの値）</param>
        /// <param name="relayState">`RelayState`</param>
        /// <remarks>
        /// **トップレベルの GET には認証 Cookie が付く**ので、**ここで未サインインなら、本当に未サインイン**である。
        /// **これからサインインするので、ForceAuthn は満たされる**（印が無いと、サインインの後にもう一度サインアウトさせることになる）。
        /// **確かめられない要求には残さない**（応答はサインインの後に、従来どおり確かめて返す）。**読めなくても、サインインへは送る。**
        /// **IsPassive の要求には残さない**（サインインへ送らず、エラーの応答を返すので。#536）。
        /// </remarks>
        /// <returns>**確かめられた IsPassive="true" の要求か**（true なら、サインインへ送らない。#536）</returns>
        private bool PeekSaml2RequestBeforeSignIn(bool isResume, string samlRequest, string relayState)
        {
            try
            {
                string iss = "", id = "";
                bool discard = false;
                XmlDocument doc = null;
                bool verified;

                if (isResume)
                {
                    //  **預けた要求は、消さずに読む**（サインインの後に、続きの口が引き出す）。
                    if (!Saml2PendingRequestCookie.Unprotect(Request.Cookies[Config.Saml2PendingRequestCookieName], DateTime.UtcNow, out samlRequest, out relayState))
                    {
                        return false;
                    }

                    verified = Saml.CmnEndpoints.VerifySamlRequest("", samlRequest, out iss, out id, out doc, out discard);
                }
                else
                {
                    verified = Saml.CmnEndpoints.VerifySamlRequest((Request.QueryString.Value ?? "").TrimStart('?'), "", out iss, out id, out doc, out discard);
                }

                if (!verified || discard)
                {
                    return false;
                }

                if (Saml.CmnEndpoints.IsPassive(doc))
                {
                    return true;
                }

                if (Saml.CmnEndpoints.IsForceAuthn(doc))
                {
                    string reAuthKey = AccountController.Saml2ReAuthRequestKey(samlRequest, relayState);

                    if (!this.HasSaml2ReAuthMark(reAuthKey))
                    {
                        this.SetSaml2ReAuthMark(reAuthKey);
                    }
                }

                return false;
            }
            catch (Exception ex)
            {
                //  **印を残せなくても、サインインへは送る**（サインインの後に、もう一度再認証を求めるだけ）。
                Logging.MyOperationTrace(string.Format(Resources.Diagnostics.LogSaml2RequestFailed,
                    "", Logging.ExceptionSummary(ex)));
                return false;
            }
        }

        /// <summary>ForceAuthn の再認証：印を残してサインアウトし、同じ要求へ戻す</summary>
        /// <param name="isPost">POST の要求か（続きの口を含む）</param>
        /// <param name="samlRequest">`SAMLRequest`</param>
        /// <param name="relayState">`RelayState`</param>
        /// <param name="reAuthKey">指紋</param>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **OIDC の `SignOutForReAuthenticationAsync` と同じ手順**（#535 で決めた）：印を残す → **OP のセッションを終わらせる**（ほかの RP へログアウトを知らせる）→ サインアウト → 同じ要求へ戻す。
        /// **戻り先**：Redirect の要求は、**受けたままのクエリ**で同じ口へ（署名の対象を変えない。#294）。**POST の要求は、預け直して続きの口へ**（#448）。
        /// **戻った要求は未サインインなので、サインインの画面へ送られ、サインインの後に応答する。**
        /// </remarks>
        private async Task<ActionResult> SignOutForSaml2ReAuthenticationAsync(bool isPost, string samlRequest, string relayState, string reAuthKey)
        {
            this.SetSaml2ReAuthMark(reAuthKey);

            // **OpSessionを終わらせる**（入り直すと新しい sid になる）
            List<string> iframeUrls = this.ClearOpSession();

            await this.SignOutApplicationCookieAsync();

            string next;

            if (isPost)
            {
                //  **預け直す**（続きの口が、サインインの後に引き出す）。
                ActionResult pended = this.PendSaml2Request(samlRequest, relayState);
                RedirectResult redirect = pended as RedirectResult;

                if (redirect == null)
                {
                    //  **預けられない**（大きすぎる）。**理由は PendSaml2Request が残している。**
                    return pended;
                }

                next = redirect.Url;
            }
            else
            {
                next = Url.Content("~" + Config.Saml2RequestEndpoint) + "?" + (Request.QueryString.Value ?? "").TrimStart('?');
            }

            // **ブラウザ経由で伝えてから、同じ要求へ進む**（#310）。
            ActionResult frontChannel = this.FrontChannelLogoutView(iframeUrls, next);
            if (frontChannel != null) { return frontChannel; }

            return Redirect(next);
        }

        #endregion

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
        /// <param name="secondLevelStatusCode">2 段目の状態コード（null なら書かない。#539）</param>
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
            XmlDocument samlRequest, XmlNamespaceManager samlNsMgr,
            SAML2Enum.SecondLevelStatusCode? secondLevelStatusCode = null)
        {
            string rtnUrl = "";
            string samlResponse = "";
            string queryString = "";

            SAML2Enum.ProtocolBinding? protocolBinding = Saml.CmnEndpoints.CreateSamlResponse(
                identity, SAML2Enum.AuthnContextClassRef.PasswordProtectedTransport, statusCode,
                iss, relayState, inResponseTo,
                out rtnUrl, out samlResponse, out queryString, samlRequest, samlNsMgr,
                secondLevelStatusCode: secondLevelStatusCode);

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
