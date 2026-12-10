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
//* クラス日本語名  ：OAuth2EndpointController の 要求オブジェクト（/par・/ros）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/30  玄人 幸道         新規（OAuth2EndpointController.cs から partial に分割。#294）
//*  2026/10/30  玄人 幸道         /ros の summary を POST に直し、失敗を JSON のエラーで返す（#294）
//*  2026/10/30  玄人 幸道         /par で同じ名前のパラメタが 2 回来たら invalid_request で断る（#294）
//*  2026/11/01  玄人 幸道         Extensions/Sts へ移したエンドポイントの部品（CmnRequestObjectEndpoint）を呼ぶ（#321）
//*  2026/11/06  玄人 幸道         Open棟梁 の OAuth2AndOIDCConst に在る名前は、そちらを使うようにした（OpenTouryo#663。#337）
//*  2026/11/10  玄人 幸道         PAR の応答を Dictionary<string, object> で受ける（expires_in を数値で返す。#353）
//*  2026/11/13  玄人 幸道         PAR の DPoP ヘッダを渡す（RFC 9449 §10.1。#365）
//*  2026/11/13  玄人 幸道         client_assertion を CmnEndpoints.GetClientAssertion で取り出す（client_assertion_type を必須にする。#368）
//*  2026/11/20  玄人 幸道         client_assertion を Open棟梁 の OAuth2AndOIDCSpec.GetClientAssertion で取り出す（型の必須は上流で直った。OpenTouryo#688。#412）
//*  2026/12/10  玄人 幸道         預ける要求の数が上限（RequestObjectMaxCount）に当たっていたら、503 ＋ Retry-After を返す（#511）
//*  2026/12/10  玄人 幸道         PAR が大きさの上限で断ったときは 413 を返すようにした（RFC 9126 §2.3。#513）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

using MultiPurposeAuthSite.Extensions.Sts;
using Token = MultiPurposeAuthSite.TokenProviders;

using System.IO;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Security.Cryptography.X509Certificates;

using System.Web;
using System.Web.Http;
using System.Net;
using System.Net.Http;
using System.Net.Http.Formatting;

using Newtonsoft.Json;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Framework.Presentation;

namespace MultiPurposeAuthSite.Controllers
{
    /// <summary>OAuth2EndpointController（要求オブジェクト（/par・/ros））</summary>
    public partial class OAuth2EndpointController
    {
        #region /par (PAR : RFC 9126)

        /// <summary>
        /// 認可要求を先に預かり、request_uri を払い出す WebAPI（PAR。RFC 9126）（#229）
        /// POST: /par
        /// </summary>
        /// <param name="formData">FormDataCollection</param>
        /// <returns>成功は 201、エラーは 400 / 401</returns>
        /// <remarks>
        /// **独自の /ros とは別の口。** /ros は署名付き JWT を生の本文で受け、クライアント認証をしない
        /// （後方互換のため残している）。こちらは RFC のとおり、フォーム形式＋クライアント認証で受ける。
        /// </remarks>
        [HttpPost]
        public IHttpActionResult PushedAuthorizationRequest(FormDataCollection formData)
        {
            // **資格情報を受け取るので、キャッシュに残さない**（#218 と同じ理由）。
            this.SetNoStore();

            //  **預ける要求の数が上限に当たっていたら、預けない**（#511）。
            HttpResponseMessage full = OAuth2EndpointController.DepositFull();

            if (full != null)
            {
                return this.ResponseMessage(full);
            }

            Dictionary<string, string> err = new Dictionary<string, string>();

            if (formData == null)
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                err.Add(OAuth2AndOIDCConst.error_description, "Form data is null.");

                return this.OAuth2Error(err, Const.EndpointPar);
            }

            // client_secret_basic
            if (!Token.CmnEndpoints.GetBasicCredentials(
                HttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization],
                out string client_id, out string client_secret))
            {
                // client_secret_post
                client_id = formData[OAuth2AndOIDCConst.client_id];
                client_secret = formData[OAuth2AndOIDCConst.client_secret];
            }

            // private_key_jwt / mTLS
            string assertion = OAuth2AndOIDCSpec.GetClientAssertion(
                formData[OAuth2AndOIDCConst.client_assertion],
                formData[OAuth2AndOIDCConst.client_assertion_type],
                formData[OAuth2AndOIDCConst.assertion]);
            X509Certificate2 x509 = Request.GetClientCertificate();

            NameValueCollection parameters = formData.ReadAsNameValueCollection();

            //  **同じ名前のパラメタが 2 回来たら断る**（RFC 6749 §3.1 / RFC 9126 §2.1。#294）。
            //    **以前はカンマでつないだ 1 つの値として受けていた。**
            foreach (string key in parameters.AllKeys)
            {
                string[] values = parameters.GetValues(key);

                if (values != null && 1 < values.Length)
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                    err.Add(OAuth2AndOIDCConst.error_description, "A parameter is included more than once.");

                    return this.OAuth2Error(err, Const.EndpointPar);
                }
            }

            //  **`DPoP` ヘッダが在れば、その鍵にコードを縛る**（RFC 9449 §10.1。#365）。
            string dPoPProof = HttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_DPoP];

            if (CmnRequestObjectEndpoint.PushedAuthorizationRequest(
                client_id, client_secret, assertion, x509, parameters, dPoPProof,
                out Dictionary<string, object> ret, out err))
            {
                // RFC 9126 §2.2 : 成功は 201
                return this.Content(HttpStatusCode.Created,
                    ret, new System.Net.Http.Formatting.JsonMediaTypeFormatter());
            }

            //  **大きさの上限で断ったときは 413**（RFC 9126 §2.3。#513）。本文は従来どおり JSON の error。
            if (CmnRequestObjectEndpoint.IsTooLarge(err))
            {
                this.TraceErrorResponse(413, err);
                return this.ResponseMessage(this.Request.CreateResponse((HttpStatusCode)413, err));
            }

            return this.OAuth2Error(err, Const.EndpointPar);
        }

        #endregion

        #region /ros (RequestObject)

        /// <summary>
        /// RequestObjectを登録するWebAPI
        /// POST: /ros
        /// </summary>
        /// <returns>HttpResponseMessage</returns>
        [HttpPost]
        public HttpResponseMessage RequestObjectUri()
        {
            // RequestObjectを取り出す。
            //  **預ける要求の数が上限に当たっていたら、預けない**（#511。本文を読む前に断る）。
            HttpResponseMessage full = OAuth2EndpointController.DepositFull();

            if (full != null)
            {
                return full;
            }

            string body = new StreamReader(HttpContext.Current.Request.InputStream).ReadToEnd();

            // **処理は CommonLibrary（#235）。** 両アプリに同じものを書いていた。
            //   ここは、本文を渡して応答を包むだけ。
            if (CmnRequestObjectEndpoint.RegisterRequestObject(body, out Dictionary<string, object> ret))
            {
                // 成功
                return new HttpResponseMessage()
                {
                    Content = new JsonContent(JsonConvert.SerializeObject(
                        ret, Newtonsoft.Json.Formatting.None)),
                    StatusCode = HttpStatusCode.Created
                };
            }

            // 失敗
            //   **JSON のエラーで返す**（#294。以前は本文の無い 400 だった）。
            return new HttpResponseMessage(HttpStatusCode.BadRequest)
            {
                Content = new JsonContent(JsonConvert.SerializeObject(new Dictionary<string, string>()
                {
                    { OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object },
                    { OAuth2AndOIDCConst.error_description, "The request object is not accepted." }
                }))
            };
        }

        #endregion

        #region 預ける要求の数の上限（#511）

        /// <summary>預ける要求の数が上限に当たっていれば、`503` ＋ `Retry-After` の応答を返す</summary>
        /// <returns>当たっていれば応答、当たっていなければ null</returns>
        /// <remarks>
        /// **HTTP の層の断り**であり、OAuth のエラー応答にはしない（口ごとのレート制限の `429` と同じ。RFC 9126 §2.3 は、
        /// サーバの事情で預かれないときの応答を決めていない）。**本体は返さない。**
        /// </remarks>
        private static HttpResponseMessage DepositFull()
        {
            int? retryAfter = RequestObjectProvider.DepositRetryAfterSeconds();

            if (!retryAfter.HasValue)
            {
                return null;
            }

            HttpResponseMessage response = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(
                System.TimeSpan.FromSeconds(retryAfter.Value));

            return response;
        }

        #endregion
    }
}