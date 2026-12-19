//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License. 
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
#endregion

//**********************************************************************************
//* クラス名        ：OAuth2EndpointController
//* クラス日本語名  ：OAuth2EndpointController の プッシュ通知
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/30  玄人 幸道         新規（OAuth2EndpointController.cs から partial に分割。#294）
//*  2026/10/30  玄人 幸道         認証デバイスのクライアントに発行したトークンだけを受ける（#294）
//*  2026/11/02  玄人 幸道         デバイス トークンの更新が競合で失敗したら、成功と答えない（#316）
//*  2026/11/03  玄人 幸道         デバイス トークンの更新が競合したら、読み直して書き直す（#331）
//*  2026/12/12  玄人 幸道         保存する列の幅（2000 文字）を超える device_token を 400 で断る（Oracle・PostgreSQL で 500 になっていた。#522）
//*  2026/12/15  玄人 幸道         トークンから利用者を引くのを CmnAccessToken.UserOf にし、利用者の関わらないトークンでは引かないようにした（RFC 9700 §4.15.1。#544）
//*  2026/12/17  玄人 幸道         2FA のプッシュの承認に、サインインの試みの値（attempt）を求め、その試みに結び付けて記録する（#560）
//*  2026/12/19  玄人 幸道         承認のコードは確かめるだけで、使ったコードとして記録しない（#585）
//**********************************************************************************

using MultiPurposeAuthSite;
using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;   // UserManagerCore（#331）
using MultiPurposeAuthSite.Util;
using MultiPurposeAuthSite.Util.IdP;
using MultiPurposeAuthSite.Util.Sts;

using Token = MultiPurposeAuthSite.TokenProviders;
using Sts = MultiPurposeAuthSite.Extensions.Sts;

using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Cors;
using Microsoft.AspNetCore.Identity;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Framework.StdMigration;

namespace MultiPurposeAuthSite.Controllers
{
    /// <summary>OAuth2EndpointController（プッシュ通知）</summary>
    public partial class OAuth2EndpointController
    {
        #region プッシュ通知

        /// <summary>
        /// ユーザ情報にデバイス・トークンを追加
        /// POST: /SetDeviceToken
        /// </summary>
        /// <param name="formData">
        /// - device_token
        /// </param>
        /// <returns>
        /// 成功は 200 と "OK"。失敗は本文 "NG" のまま、
        /// トークンの不備は 401（WWW-Authenticate: Bearer）、パラメタの不備は 400（#196）
        /// </returns>
        /// <remarks>
        /// 認証デバイス（authentication_device）が、サインインの後に呼ぶ（端末の登録）。
        /// </remarks>
        [HttpPost]
        [EnableCors(Const.CorsPolicyBrowserApi)]   // 同上（#265）
        public async Task<IActionResult> SetDeviceToken(IFormCollection formData)
        {
            string device_token = (formData == null) ? null : (string)formData[Const.ParamDeviceToken];

            //  **保存する列の幅を超える値も、パラメタの不備とする**（#522。`Const.MaxLengthOfDeviceToken`）。
            //    以前は Oracle・PostgreSQL のストアだけ、保存のところで 500 になっていた。
            if (string.IsNullOrEmpty(device_token)
                || device_token.Length > Const.MaxLengthOfDeviceToken)
            {
                // パラメタの不備（#196 : 400）
                return this.NGResult(400, Const.EndpointSetDeviceToken, null);
            }

            // クライアント認証（Bearer トークン）
            if (!AuthenticationHeader.GetAccessToken(
                MyHttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization],
                out string bearerToken, out string authScheme))
            {
                // トークンが無い（RFC 6750 3.1 : エラー コードを付けない）（#196 : 401）
                return this.NGResult(401, Const.EndpointSetDeviceToken, null);
            }

            // 証明書に紐づくトークンは、その証明書を提示した要求でしか使えない（RFC 8705 3）
            //  **`out` の変数は、条件の前で宣言する**（#311 の段階 4）。
            //    **`&&` で呼ばれないことが在る**ので、
            //    **条件の中で宣言すると「代入されていない」ことになる。**
            string dpopError = null;

            if (Token.CmnAccessToken.VerifyAccessToken(bearerToken, out JObject claims, out ClaimsIdentity identity)
                && Token.CmnAccessToken.VerifyCertificateBinding(identity, Request.HttpContext.Connection.ClientCertificate)
                //  **DPoP に縛られたトークンは、その鍵の証明と一緒でしか使えない**
                //    （RFC 9449 §7.1。#311 の段階 2）。
                && this.VerifyDPoP(identity, bearerToken, authScheme == OAuth2AndOIDCConst.DPoP, out dpopError))
            {
                // ClientIdの取り出し
                Claim ClientId = identity.Claims.Where(
                    x => x.Type == OAuth2AndOIDCConst.UrnAudienceClaim).FirstOrDefault<Claim>();

                //  **認証デバイスのクライアントに発行したトークンだけを受ける**（#294。`IsAuthenticationDeviceToken`）。
                ApplicationUser user = OAuth2EndpointController.IsAuthenticationDeviceToken(ClientId)
                    //  **利用者の関わらないトークン（client_credentials・JWT Bearer）では、利用者を引かない**（`UserOf`。#544）。
                    ? Token.CmnAccessToken.UserOf(identity, ClientId.Value) : null;

                if (user != null)
                {
                    // デバイストークンの保存
                    //  **競合で書けなかったのに `OK` と答えると、通知が届かないまま気づけない**（#316）。
                    //  **競合したら、読み直して書き直す**（#331）。端末は送り直さないので、
                    //    **同じ利用者の別の更新（サインインの数えなど）と重なるだけで、500 になっていた。**
                    return (await ((UserManagerCore)UserManager).UpdateWithRetryAsync(
                            user, x => x.DeviceToken = device_token)).Succeeded
                        ? this.Ok("OK")
                        : this.NGResult(500, Const.EndpointSetDeviceToken, null);
                }
            }

            // 無効なトークン、またはユーザの無いトークン（RFC 6750 3.1 : invalid_token）（#196 : 401）
            return this.NGResult(401, Const.EndpointSetDeviceToken,
                dpopError ?? OAuth2AndOIDCConst.invalid_token);
        }

        /// <summary>
        /// 2FAのプッシュ承認を受信
        /// POST: /2fa_result
        /// </summary>
        /// <param name="formData">code・attempt（プッシュで受け取ったサインインの試みの値。#560）</param>
        /// <returns>
        /// 成功は 200 と "OK"。失敗は本文 "NG" のまま、
        /// トークンの不備は 401（WWW-Authenticate: Bearer）、コードの不備は 400（#213）
        /// </returns>
        /// <remarks>
        /// 認証デバイス（authentication_device）が、プッシュ通知で受け取った 2FA のコードを送り返す。
        /// **ブラウザの 2FA セッションは Cookie にあり、端末からは触れない**ので、
        /// ここでは「誰がどのコードを承認したか」を記録するだけ。
        /// サインインを完了させるのは、待っているブラウザ側（Account/TwoFactorPushStatus）。
        /// </remarks>
        [HttpPost]
        [EnableCors(Const.CorsPolicyBrowserApi)]   // 同上（#265）
        public async Task<IActionResult> TwoFactorPushResult(IFormCollection formData)
        {
            // クライアント認証（Bearer トークン）
            if (!AuthenticationHeader.GetAccessToken(
                MyHttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization],
                out string bearerToken, out string authScheme))
            {
                // トークンが無い（RFC 6750 3.1 : エラー コードを付けない）
                return this.NGResult(401, Const.EndpointTwoFactorResult, null);
            }

            ApplicationUser user = null;

            // 証明書に紐づくトークンは、その証明書を提示した要求でしか使えない（RFC 8705 3）
            //  **`out` の変数は、条件の前で宣言する**（#311 の段階 4）。
            //    **`&&` で呼ばれないことが在る**ので、
            //    **条件の中で宣言すると「代入されていない」ことになる。**
            string dpopError = null;

            if (Token.CmnAccessToken.VerifyAccessToken(bearerToken, out JObject claims, out ClaimsIdentity identity)
                && Token.CmnAccessToken.VerifyCertificateBinding(identity, Request.HttpContext.Connection.ClientCertificate)
                //  **DPoP に縛られたトークンは、その鍵の証明と一緒でしか使えない**
                //    （RFC 9449 §7.1。#311 の段階 2）。
                && this.VerifyDPoP(identity, bearerToken, authScheme == OAuth2AndOIDCConst.DPoP, out dpopError))
            {
                // ClientIdの取り出し
                Claim ClientId = identity.Claims.Where(
                    x => x.Type == OAuth2AndOIDCConst.UrnAudienceClaim).FirstOrDefault<Claim>();

                //  **認証デバイスのクライアントに発行したトークンだけを受ける**（#294。`IsAuthenticationDeviceToken`）。
                if (OAuth2EndpointController.IsAuthenticationDeviceToken(ClientId))
                {
                    //  **利用者の関わらないトークン（client_credentials・JWT Bearer）では、利用者を引かない**（`UserOf`。#544）。
                    user = Token.CmnAccessToken.UserOf(identity, ClientId.Value);
                }
            }

            if (user == null)
            {
                // 無効なトークン、またはユーザの無いトークン（RFC 6750 3.1 : invalid_token）
                return this.NGResult(401, Const.EndpointTwoFactorResult,
                dpopError ?? OAuth2AndOIDCConst.invalid_token);
            }

            string code = (formData == null) ? null : (string)formData["code"];

            if (string.IsNullOrEmpty(code))
            {
                // パラメタの不備
                return this.NGResult(400, Const.EndpointTwoFactorResult, null);
            }

            // **保存する前に、そのコードがこの利用者のものかを確かめる。**
            //   他人のコードや、期限切れ・でたらめなコードを記録させないため。
            //   プロバイダは、送信時（AccountController.SendCode）と揃える。
            //  **確かめるだけで、使ったコードとして記録しない**（#585）。**承認したコードで、待っているブラウザがサインインする**ので、
            //    ここで記録すると、そのサインインが「使ったことのあるコード」で断られる。
            bool verified;

            using (TwoFactorCodeLedger.VerifyOnly())
            {
                verified = await UserManager.VerifyTwoFactorTokenAsync(user, "Email", code);
            }

            if (!verified)
            {
                // 合わないコード（存在を推測させないよう、パラメタの不備と同じ応答にする）
                return this.NGResult(400, Const.EndpointTwoFactorResult, null);
            }

            // 承認を記録する（待っているブラウザが拾う）
            //  **承認は、プッシュで送ったサインインの試み（attempt）に結び付ける**（OWASP ASVS 5.0.0 6.6.2。#560）。
            //    以前は利用者の Id に結び付けたので、同じ利用者の 2FA の途中にある、どのブラウザでも受け取れた。
            //    **作っていない試み・ほかの利用者の試み・期限切れは、記録しない**（コードの不備と同じ応答にする）。
            //    試みの値を送り返さない古い認証デバイスのアプリは、ここで断られる（コードの手入力では完了できる）。
            string attempt = (formData == null) ? null : (string)formData[TwoFactorPushProvider.AttemptDataKey];

            if (!TwoFactorPushProvider.Approve(user.Id, attempt, code))
            {
                return this.NGResult(400, Const.EndpointTwoFactorResult, null);
            }

            return this.Ok("OK");
        }

        #endregion
    }
}