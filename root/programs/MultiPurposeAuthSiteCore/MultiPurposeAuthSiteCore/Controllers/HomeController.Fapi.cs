//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：HomeController
//* クラス日本語名  ：HomeController の 自己テストの FAPI（FAPI1・FAPI2・CIBA）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/31  玄人 幸道         新規（HomeController.cs から partial に分割。#294）
//*  2026/10/31  玄人 幸道         FAPI2 で Request Object を預けられなければ再表示（500 にしない）。値を URL 符号化（#294）
//*  2026/10/31  玄人 幸道         CIBA の login_hint に TestUserSuffix を付ける（ROPC と揃える。#294）
//*  2026/11/08  玄人 幸道         FAPI2 のボタンで PKCE（S256）を使う。PAR の認証は登録の方法で送り、MTLS のボタンを足した（#345）
//*  2026/11/17  玄人 幸道         FAPI1 のスターターは、JARM（response_mode=jwt）で要求するようにした（#381）
//*  2026/12/09  玄人 幸道         /ros に預ける FAPI2 のボタン（FAPI2 CC）の組み立てを消した（fapi2 の登録は、PAR を使わない認可要求を断る。#497）
//*  2026/12/09  玄人 幸道         FAPI1 のボタンは、署名した Request Object を /ros に預けて送る（fapi1 の登録は、署名した Request Object を伴わない認可要求を断る。#498）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Util.Sts;
using MultiPurposeAuthSite.Util.Test;

using System.Threading.Tasks;

using Microsoft.AspNetCore.Mvc;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Security.Pwd;
using Touryo.Infrastructure.Public.FastReflection;

namespace MultiPurposeAuthSite.Controllers
{
    /// <summary>HomeController（自己テストの FAPI（FAPI1・FAPI2・CIBA））</summary>
    public partial class HomeController
    {
        #region Assemble

        #region FAPI
        /// <summary>FAPI1スターターを組み立てて返す</summary>
        /// <param name="response_type">string</param>
        /// <returns>認可エンドポイントの URL（Request Object を預けられなければ null）</returns>
        private Task<string> AssembleFAPI1StarterAsync(string response_type)
        {
            //  **OIDC でない FAPI1**：scope は OAuth2 のもので、nonce は入れない（従来のボタンと同じ）。
            return this.AssembleFAPI1RosStarterAsync(response_type, Const.SelfTestScopes, "");
        }

        /// <summary>FAPI1 + OIDCスターターを組み立てて返す</summary>
        /// <param name="response_type">string</param>
        /// <returns>認可エンドポイントの URL（Request Object を預けられなければ null）</returns>
        private Task<string> AssembleFAPI1_OIDCStarterAsync(string response_type)
        {
            return this.AssembleFAPI1RosStarterAsync(response_type, Const.OidcScopes, this.Nonce);
        }

        /// <summary>FAPI1 のスターターを、署名した Request Object を `/ros` に預けて組み立てる（#498）</summary>
        /// <param name="response_type">string</param>
        /// <param name="scopes">scope</param>
        /// <param name="nonce">nonce（空なら入れない）</param>
        /// <returns>認可エンドポイントの URL（Request Object を預けられなければ null）</returns>
        /// <remarks>
        /// **fapi1 の登録は、署名した Request Object を伴わない認可要求を断る**（FAPI 1.0 Advanced §5.2.2 の 1。#498）。
        /// **以前は平文のクエリで送っていた。** 預け先は **`/ros`**（独自。RFC 9101 §5.2.1 の任意機能。クライアント認証は無い）。
        /// **PAR は fapi1 では任意**（FAPI 1.0 Advanced §5.2.2 の 11）なので、ボタンの意味（PKCE の有無など）は変えない。
        /// **認可エンドポイントは Request Object の中のパラメタだけを使う**（同 §5.2.2 の 10）ので、
        /// **画面の prompt・max_age は効かない**（PAR のボタンと同じ。Request Object の max_age は `SelfTestClient.CreateRequestObject` が決める）。
        /// </remarks>
        private async Task<string> AssembleFAPI1RosStarterAsync(string response_type, string scopes, string nonce)
        {
            if (this.ClarifyRedirectUri)
            {
                string temp = Helper.GetInstance().GetClientsRedirectUri(this.ClientId, response_type);
                this.RedirectUri = CmnEndpoints.GetRedirectUriFromConstr(temp);
            }

            // **fapi1 の登録は JARM の要求だけを受ける**（FAPI 1.0 Advanced §5.2.2 の 2。#381）。
            //   **画面で JARM を選んでいなければ、jwt にする。**
            this.UseJarmForFapi1();

            // テストコードで、clientを識別するために、Stateに細工する。
            //   **code_challenge は Request Object に入る**（RFC 9101 §4。PKCE のボタンだけ。#245）。
            SelfTestClient.PushResult ret = await SelfTestClient.RegisterRequestObjectAsync(
                this.ClientId, response_type, this.ResponseMode, this.RedirectUri,
                OAuth2AndOIDCEnum.ClientMode.fapi1.ToStringByEmit() + ":" + this.State, nonce,
                null, this.CodeChallenge, scopes);

            if (string.IsNullOrEmpty(ret.RequestUri))
            {
                // 署名の検証ができなかった、または預けられなかった。
                return null;
            }

            // request_uri の認可リクエストを投げる。
            //   **client_id も付ける**（RFC 9101 §5 は、request_uri と一緒に client_id を求める。#498）。
            return this.OAuth2AuthorizeEndpoint + string.Format("?client_id={0}&request_uri={1}", Enc(this.ClientId), Enc(ret.RequestUri));
        }

        /// <summary>FAPI1 のスターターの response_mode を、JARM にする（#381）</summary>
        /// <remarks>
        /// **fapi1 の登録は、JARM（jwt・query.jwt・fragment.jwt・form_post.jwt）の要求だけを受ける**（FAPI 1.0 Advanced §5.2.2 の 2）。
        /// **画面で JARM を選んでいれば、それを使う。** それ以外（空・query など）は jwt にする。
        /// **受け口（AccountController の自己テスト）は JARM を検証して読む。**
        /// </remarks>
        private void UseJarmForFapi1()
        {
            if (!CmnEndpoints.IsJarmResponseMode(this.ResponseMode))
            {
                this.ResponseMode = OAuth2AndOIDCEnum.ResponseMode.jwt.ToStringByEmit();
            }
        }

        /// <summary>FAPI2CC ＋ PAR のスターターを組み立てて返す（#246）</summary>
        /// <param name="response_type">string</param>
        /// <returns>認可エンドポイントの URL（預けられなければ null）</returns>
        /// <remarks>
        /// **FAPI 2.0 の正規の形。** 認可リクエストを **PAR（RFC 9126）に預けてから**認可する。
        /// **以前の `/ros` に預ける形（FAPI2 CC のボタン）は消した**（fapi2 の登録は、PAR を使わない認可要求を断る。FAPI 2.0 Security Profile §5.3.2.2 の 3。#497）。
        /// 下の表は、その違い（預け先と認証）の記録として残す。
        ///
        /// | | /ros（独自。RFC 9101 5.2.1 の任意機能として維持） | /par（RFC 9126） |
        /// |---|---|---|
        /// | 認証 | **無し**（Request Object の署名だけ） | **クライアント認証**（登録の方法。明示が無ければ private_key_jwt。#345） |
        /// | 本文 | 署名付き JWT を生で | フォーム（request に JAR を入れる） |
        /// | 応答 | iss / aud / request_uri / exp | **request_uri / expires_in** |
        ///
        /// **組み立てと預けは SelfTestClient**（Open棟梁 の
        /// `OAuth2AndOIDCClient.PushAuthorizationRequestAsync` を通る）。
        /// E2E は実装側のライブラリを使わないので、**相互接続性の確認はここにしか無い。**
        ///
        /// **預けた結果は画面に出す**（request_uri / expires_in）。目視で確かめるため。
        /// </remarks>
        private async Task<string> AssembleFAPI2ParStarterAsync(string response_type)
        {
            if (this.ClarifyRedirectUri)
            {
                string temp = Helper.GetInstance().GetClientsRedirectUri(this.ClientId, response_type);
                this.RedirectUri = CmnEndpoints.GetRedirectUriFromConstr(temp);
            }

            // テストコードで、clientを識別するために、Stateに細工する。
            //   **code_challenge は Request Object に入る**（RFC 9101 §4。#345）。
            SelfTestClient.PushResult ret = await SelfTestClient.PushAuthorizationRequestAsync(
                this.ClientId, response_type, this.ResponseMode, this.RedirectUri,
                OAuth2AndOIDCEnum.ClientMode.fapi2.ToStringByEmit() + ":" + this.State, this.Nonce,
                SelfTestClient.SampleClaims(), this.CodeChallenge);

            // 画面に出す（目視で確かめるもの）
            ViewBag.AuthRequestPushUri = ret.Endpoint;
            ViewBag.ClientId = this.ClientId;
            ViewBag.AuthMethod = ret.AuthMethod; // 登録の方法（#345。以前は private_key_jwt の固定）
            ViewBag.RequestObject = ret.RequestObject;
            ViewBag.RequestObjectJson = ret.RequestObjectJson;
            ViewBag.Response = ret.Response;
            ViewBag.RequestUri = ret.RequestUri;
            ViewBag.ExpiresIn = ret.ExpiresIn;

            if (string.IsNullOrEmpty(ret.RequestUri))
            {
                // 預けられなかった（応答をそのまま画面で見せる）。
                return null;
            }

            // request_uri の認可リクエスト
            return this.OAuth2AuthorizeEndpoint + string.Format("?request_uri={0}", Enc(ret.RequestUri));
        }

        #endregion

        #region FAPI CIBA
        /// <summary>FAPI CIBA Profile を通し、結果の画面を返す</summary>
        /// <returns>ActionResult（CibaProfileResponse 画面）</returns>
        /// <remarks>
        /// **通しの本体は `SelfTestClient.RunCibaProfileAsync`**（#246 で両アプリから寄せた）。
        /// ここは client_id と login_hint を選び、結果を画面に渡すだけ。
        ///
        /// **以前は結果を URL（`?ret=OK_…`）で返していた**（#246 の 3-a）。
        /// `OK_` が接頭辞で、その後ろが判定という形だったため、
        /// **`?ret=OK_ABNORMAL_END` が成功なのか失敗なのか読めなかった。**
        /// </remarks>
        private async Task<ActionResult> AssembleFAPICibaProfileStarterAsync()
        {
            // **承認を待つ上限（秒）。**
            //   認証デバイスでの承認を待つが、待ち続けはしない（#246 の 3-b）。
            //   net48 の ASP.NET は要求を 110 秒（executionTimeout の既定）で打ち切るので、それより短くする。
            const int MaxWaitSeconds = 60;

            SelfTestClient.CibaResult result = await SelfTestClient.RunCibaProfileAsync(
                this.ClientId,      // FAPI2用か自前のクライアント
                // プッシュ通知の対象となるアカウント（#151 の段階 3 で利用者名とメアドを分けた）。
                //   **接尾辞を付ける**（#294。種データの名前に付く。#260）。ROPC の自己テストと同じ利用者。
                "tanaka" + Config.TestUserSuffix,
                MaxWaitSeconds);

            ViewBag.ClientId = this.ClientId;
            ViewBag.Verdict = result.Verdict;
            ViewBag.Reason = result.Reason;
            ViewBag.CibaAuthorizeEndpoint = result.Endpoint;
            ViewBag.RequestObject = result.RequestObject;
            ViewBag.RequestObjectJson = result.RequestObjectJson;
            ViewBag.AuthZResponse = result.AuthZResponse;
            ViewBag.AuthReqId = result.AuthReqId;
            ViewBag.Interval = result.Interval;
            ViewBag.ExpiresIn = result.ExpiresIn;
            ViewBag.PollIntervalSeconds = result.PollIntervalSeconds;
            ViewBag.PollCount = result.PollCount;
            ViewBag.WaitLimitSeconds = result.WaitLimitSeconds;
            ViewBag.TokenResponse = result.TokenResponse;
            ViewBag.UserInfoResponse = result.UserInfoResponse;

            return View("CibaProfileResponse");
        }
        #endregion

        #endregion

        #region Action Method

        #region Financial-grade API

        #region FAPI1

        /// <summary>Test Authorization Code Flow (FAPI1)</summary>
        /// <returns>ActionResult（Request Object を預けられなければ null。理由は ModelState）</returns>
        private async Task<ActionResult> AuthorizationCodeFAPI1Async()
        {
            this.InitOAuth2Params();

            // Assemble
            string redirect = await this.AssembleFAPI1StarterAsync(
                OAuth2AndOIDCConst.AuthorizationCodeResponseType);

            return this.RedirectToFapi1Starter(redirect);
        }

        /// <summary>Test Authorization Code Flow (FAPI1, OIDC)</summary>
        /// <returns>ActionResult（Request Object を預けられなければ null。理由は ModelState）</returns>
        private async Task<ActionResult> AuthorizationCodeFAPI1_OIDCAsync()
        {
            this.InitOAuth2Params();

            // Assemble
            string redirect = await this.AssembleFAPI1_OIDCStarterAsync(
                OAuth2AndOIDCConst.AuthorizationCodeResponseType);

            return this.RedirectToFapi1Starter(redirect);
        }

        /// <summary>Test Authorization Code Flow (FAPI1 PC, PKCE)</summary>
        /// <returns>ActionResult（Request Object を預けられなければ null。理由は ModelState）</returns>
        private async Task<ActionResult> AuthorizationCodeFAPI1_PKCEAsync()
        {
            this.InitOAuth2Params();

            // 追加のパラメタ
            this.CodeVerifier = GetPassword.Base64UrlSecret(50);
            this.CodeChallenge = OAuth2AndOIDCClient.PKCE_S256_CodeChallengeMethod(this.CodeVerifier);

            // Assemble
            // **S256 で計算した値なので、宣言も S256 にする**（#245 の段階 2）。
            //   plain と宣言していたため、トークン要求で challenge == verifier の比較になり、
            //   **このボタンは必ず失敗していた**（FAPI 1.0 Advanced も S256 を求める）。
            //   **code_challenge・code_challenge_method（S256）は Request Object に入る**（#498。Open棟梁 が S256 を入れる）。
            string redirect = await this.AssembleFAPI1_OIDCStarterAsync(
                OAuth2AndOIDCConst.AuthorizationCodeResponseType);

            return this.RedirectToFapi1Starter(redirect);
        }

        /// <summary>FAPI1 のスターターへリダイレクトする（預けられなければ null。#498）</summary>
        /// <param name="redirect">認可エンドポイントの URL（預けられなければ null）</param>
        /// <returns>ActionResult（null なら、呼び出し元が画面を出し直す）</returns>
        private ActionResult RedirectToFapi1Starter(string redirect)
        {
            if (string.IsNullOrEmpty(redirect))
            {
                // **預けられなかった**（以前の FAPI2 CC のボタンと同じ。Redirect(null) の例外で 500 にしない。#294）。
                ModelState.AddModelError("", "The request object could not be registered (/ros).");
                return null;
            }

            this.SaveOAuth2Params();

            return Redirect(redirect);
        }

        #endregion

        #region FAPI2

        /// <summary>Test Authorization Code Flow (FAPI2 CC, PAR)（#246）・(FAPI2 CC, PAR, MTLS)（#345）</summary>
        /// <returns>ActionResult</returns>
        /// <remarks>
        /// **預けた結果を画面で見せてから、続けて認可へ進む。**
        /// 他のスターターのように直接リダイレクトしないのは、
        /// **request_uri と expires_in を目視で確かめる**ため（#246）。
        ///
        /// **MTLS のボタンも、これを通る**（#345）。違いは選んだ登録（`tls_client_auth` を明示したもの）だけで、
        /// **PAR とトークン要求の認証は、登録の方法で決まる**（`SelfTestClient.CredentialOf`）。
        /// </remarks>
        private async Task<ActionResult> AuthorizationCodeFAPI2ParAsync()
        {
            this.InitOAuth2Params();

            // 追加のパラメタ（PKCE。#345）
            this.SetFapi2Pkce();

            // Assemble
            string redirect = await this.AssembleFAPI2ParStarterAsync(
                OAuth2AndOIDCConst.AuthorizationCodeResponseType);

            this.SaveOAuth2Params();

            ViewBag.AuthorizeUrl = redirect;

            return View("PushedAuthorizationResponse");
        }

        /// <summary>FAPI2 のボタンの PKCE（S256）を用意する（#345）</summary>
        /// <remarks>
        /// **FAPI 2.0 は、PAR と S256 の PKCE を求める**（FAPI 2.0 Security Profile §5.3.3.2）。
        /// `code_challenge` は Request Object に入れ（`SelfTestClient.CreateRequestObject`）、
        /// `code_verifier` は Session・Cookie に置いて（`SaveOAuth2Params`）、戻りのトークン要求で送る。
        /// </remarks>
        private void SetFapi2Pkce()
        {
            this.CodeVerifier = GetPassword.Base64UrlSecret(50);
            this.CodeChallenge = OAuth2AndOIDCClient.PKCE_S256_CodeChallengeMethod(this.CodeVerifier);
        }


        #endregion

        #region CIBA

        /// <summary>Test FAPI CIBA Profile</summary>
        /// <returns>ActionResult</returns>
        private async Task<ActionResult> FAPICibaProfileAsync()
        {
            this.InitOAuth2Params();

            // Assemble（結果の画面まで組み立てる。#246 の 3-a）
            return await this.AssembleFAPICibaProfileStarterAsync();
        }

        #endregion

        #endregion

        #endregion
    }
}