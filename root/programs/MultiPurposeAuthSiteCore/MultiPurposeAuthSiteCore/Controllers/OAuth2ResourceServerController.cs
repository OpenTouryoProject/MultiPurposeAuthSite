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
//* クラス名        ：OAuth2ResourceServerController
//* クラス日本語名  ：OAuth2ResourceServerのApiController
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2017/04/24  西野 大介         新規
//*  2018/12/26  西野 大介         分割
//*  2020/02/27  西野 大介         課金エンドポイント（テスト用→解放）
//*  2020/07/22  西野 大介         クリーンアーキテクチャ維持or放棄 → 放棄
//*  2026/10/04  玄人 幸道         CORSを口ごとの属性にした（#265）
//*  2026/10/09  西野 大介         オンライン決済サービス処理の削除
//*  2026/10/18  玄人 幸道         動的クライアント登録の口を追加（#307 の段階 1）
//*  2026/10/21  玄人 幸道         jwks_uri を登録の前に取りに行く（#309 の段階 1）
//*  2026/10/22  玄人 幸道         チャレンジを DPoP にし、DPoP-Nonce を返す（#311 の段階 4）
//*  2026/10/25  玄人 幸道         登録の失敗の応答を OPERATION に記録する（障害対応のため。#294）
//*  2026/11/01  玄人 幸道         自己テストの WebAPI の呼び出しを SelfTestWebApi に付け替えた（#321）
//*  2026/11/12  玄人 幸道         動的登録で sector_identifier_uri を検査の前に取りに行くようにした（#364）
//*  2026/11/12  玄人 幸道         jwks_uri・sector_identifier_uri を取りに行くのは、認可を確かめた後だけにした（#364）
//*  2026/11/24  玄人 幸道         テスト用の資源（/TestResource。openid を求めない）を足した（#425）
//*  2026/11/24  玄人 幸道         TestHybridFlow を、既定の経路から来ても IsLockedDownTestEndpoints で閉じるようにした（#431）
//*  2026/12/22  玄人 幸道         基盤の属性から Bearer を外し、ACCESS ログの利用者の名前と送信元は ResourceAccessLogIdentity が渡すようにした（基盤の Bearer の確かめは MPAS のトークンを通さない。#613）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Network;

using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Util.Sts;
using MultiPurposeAuthSite.Util.Test;

using Token = MultiPurposeAuthSite.TokenProviders;

using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Cors;
using Microsoft.AspNetCore.Identity;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Business.Presentation;
using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Framework.StdMigration;
using Touryo.Infrastructure.Public.Security;

/// <summary>MultiPurposeAuthSite.Controllers</summary>
namespace MultiPurposeAuthSite.Controllers
{
    /// <summary>OAuth2ResourceServerのApiController（ライブラリ）</summary>
    //  **CORS はクラスに付けない**（#265）。**口ごとに属性で選ぶ。**
    //[ApiController]
    //  **基盤（`MyBaseAsyncApiController`）の Bearer の確かめは使わない**（#613）。
    //    基盤は期待する aud を `OAuth2AndOidcClientID`（MPAS では ID 連携で上流に登録した MPAS の client_id）から読むので、
    //    MPAS が RP に出すトークンは通らず、ACCESS ログの利用者の名前はいつも「未認証」だった（#612）。
    //    **口ごとの判定は、口の中の `CmnAccessToken` と #544 の `UserOf`**（縛りも口の中で確かめる）。
    //    **ACCESS ログの利用者の名前と送信元は、`ResourceAccessLogIdentity` が渡す**（ログのためだけ。口は読まない）。
    [MyBaseAsyncApiController(httpAuthHeader: EnumHttpAuthHeader.None)]
    [ResourceAccessLogIdentity]
    public class OAuth2ResourceServerController : ControllerBase
    {
        #region DI(CA)対応

        #region members & constructor

        #region members

        #region OwinContext
        /// <summary>UserManager</summary>
        private readonly UserManager<ApplicationUser> _userManager = null;
        /// <summary>UserManager</summary>
        private readonly RoleManager<ApplicationRole> _roleManager = null;
        #endregion

        #endregion

        #region constructor
        /// <summary>constructor</summary>
        /// <param name="userManager">UserManager</param>
        /// <param name="roleManager">RoleManager</param>
        public OAuth2ResourceServerController(
            UserManager<ApplicationUser> userManager,
            RoleManager<ApplicationRole> roleManager)
        {
            // UserManager
            this._userManager = userManager;
            // RoleManager
            this._roleManager = roleManager;
        }
        #endregion

        #endregion

        #region property

        #region GetOwinContext

        /// <summary>ApplicationUserManager</summary>
        private UserManager<ApplicationUser> UserManager
        {
            get
            {
                return this._userManager;
            }
        }

        /// <summary>ApplicationRoleManager</summary>
        private RoleManager<ApplicationRole> RoleManager
        {
            get
            {
                return this._roleManager;
            }
        }

        #endregion

        #endregion

        #endregion

        #region DPoP
        
        // 照合 (汎用)

        /// <summary>DPoP に縛られたトークンなら、証明を照合する（#311 の段階 2）</summary>
        /// <param name="identity">検証済みの ClaimsIdentity</param>
        /// <param name="accessToken">提示された access_token</param>
        /// <param name="isDPoP">**`DPoP` スキームで来たか**</param>
        /// <param name="dpopError">out : error（**`use_dpop_nonce` のときだけ**。#311 の段階 4）</param>
        /// <returns>使ってよければ true</returns>
        /// <remarks>
        /// **縛っていないトークン（`cnf.jkt` 無し）は、これまでどおり通る**
        /// （**DPoP を知らないクライアントに影響しない**）。
        ///
        /// **`Bearer` スキームで来た要求には、証明を渡さない** ＝
        /// **縛られたトークンなら断る**（RFC 9449 §7.1）。
        /// **縛りを「使う側の出し方」で外せてはいけない。**
        ///
        /// **`htu` は、要求のパスから設定の URL を引く**（`CmnDPoP.EndpointUriOf`。
        /// **`Host` ヘッダは見ない**）。**`htm` は、実際のメソッド**である。
        ///
        /// **`registration_access_token`（RFC 7592）には関わらない** —
        /// **あちらは JWT ではなく、登録の行に突き合わせる資格情報**である。
        /// </remarks>
        private bool VerifyDPoP(
            ClaimsIdentity identity, string accessToken, bool isDPoP, out string dpopError)
        {
            return Token.CmnAccessToken.VerifyDPoPBinding(
                identity, accessToken,
                //  **core のヘッダは `StringValues`（構造体）**なので、**文字列にしてから渡す**
                //    （`null` との三項演算子が、そのままでは通らない）。
                isDPoP ? MyHttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_DPoP].ToString() : null,
                MyHttpContext.Current.Request.Method,
                CmnDPoP.EndpointUriOf(MyHttpContext.Current.Request.Path),
                out dpopError);
        }

        #endregion

        #region DCR用

        #region CRUD (Public)

        /// <summary>
        /// 動的クライアント登録（RFC 7591 §3.1）
        /// POST: /register
        /// </summary>
        /// <returns>成功は 201、誤りは 400 / 401 / 403（RFC 7591 §3.2）</returns>
        /// <remarks>
        /// **判定と保存は `Sts.ClientRegistrationProvider`**（CommonLibrary）**に置いてある** —
        /// **net48 版と net10.0 版で振る舞いを食い違わせないため。**
        /// **ここは「HTTP の口」だけ**である。
        ///
        /// **この口は、`EnableDynamicClientRegistration` が true の配備にしか張られない**
        /// （`Startup` の経路）。**本番で使う口**なので、
        /// **`IsLockedDownTestEndpoints` の対象ではない。**
        ///
        /// **CORS は開けない**（`[DisableCors]`）— **サーバ間で叩く口**であり、
        /// **ブラウザから `client_secret` を受け取らせる必要が無い。**
        /// </remarks>
        [HttpPost]
        [DisableCors]
        public async Task<IActionResult> Register()
        {
            // **client_secret を返すので、キャッシュに残さない**（#218 と同じ理由）。
            this.SetNoStore();

            //  **要求の本体**（RFC 7591 §3.1 : `application/json`）。
            string body = "";

            using (StreamReader reader = new StreamReader(Request.Body, Encoding.UTF8))
            {
                body = await reader.ReadToEndAsync();
            }

            //  **Bearer トークン**（RFC 6750 §2.1）。
            if (!AuthenticationHeader.GetAccessToken(
                MyHttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization],
                out string bearerToken, out string authScheme))
            {
                // **トークンが無い**（RFC 6750 §3.1 : エラー コードを付けない）。
                return this.RegistrationError(401, null);
            }

            ClaimsIdentity identity = null;

            //  **`out` の変数は、条件の前で宣言する**（#311 の段階 4。`&&` の短絡）。
            //    **この口の error は登録の側が決める**ので、ここでは使わない —
            //    **チャレンジのスキームと `DPoP-Nonce` は、応答を作る所で付く。**
            string dpopError = null;

            //  **証明書に紐づくトークンは、その証明書を提示した要求でしか使えない**（RFC 8705 §3）。
            if (Token.CmnAccessToken.VerifyAccessToken(bearerToken, out JObject _, out ClaimsIdentity verified)
                && Token.CmnAccessToken.VerifyCertificateBinding(verified, Request.HttpContext.Connection.ClientCertificate)
                //  **DPoP に縛られたトークンは、その鍵の証明と一緒でしか使えない**（RFC 9449 §7.1。#311 の段階 2）。
                && this.VerifyDPoP(verified, bearerToken, authScheme == OAuth2AndOIDCConst.DPoP, out dpopError))
            {
                identity = verified;
            }

            //  **取りに行くのは、認可を確かめた後だけ**（#364）。**認可の無い要求で、OP に外の URL を取りに行かせない。**
            //    **認可が無ければ取りに行かず、`Register` が `401` / `403` で断る。**
            if (ClientRegistrationProvider.MayWarmUpForRegister(identity))
            {
                //  **本文の `jwks_uri` は、ここで 1 回取りに行く**（#309 の段階 1）。
                //    **この口は async**。**クライアント認証の経路は同期で待てない**ので、
                //    **登録の時点でキャッシュへ載せる**（**取れなければ `Validate` が `400`**）。
                await ClientRegistrationProvider.WarmUpJwksUriAsync(body);

                //  **`sector_identifier_uri` も、ここで 1 回取りに行く**（#364。OIDC Registration 1.0 §5）。
                //    **中身に `redirect_uris` が無ければ・読めなければ、`Validate` が `400`。**
                await ClientRegistrationProvider.WarmUpSectorIdentifierUriAsync(body);
            }

            int status = ClientRegistrationProvider.Register(
                body, identity, out Dictionary<string, object> ret,
                out Dictionary<string, string> err);

            if (status == 201)
            {
                return new ObjectResult(ret) { StatusCode = 201 };
            }

            return this.RegistrationError(status, err);
        }

        /// <summary>
        /// 登録を読む（RFC 7592 §2.1）
        /// GET: /register/{client_id}
        /// </summary>
        /// <param name="client_id">client_id（`registration_client_uri` の末尾）</param>
        /// <returns>成功は 200、誤りは 401 / 404</returns>
        /// <remarks>
        /// **叩けるのは `registration_access_token` だけ**である（RFC 7592 §2）。
        /// **段階 1 の専用 scope のアクセス トークンでは叩けない** —
        /// **作る権限と、直す権限は別物**である。
        ///
        /// **知らない `client_id` も、他人のトークンも `401`**（§2.1 の MUST。**`404` にしない**）。
        /// </remarks>
        [HttpGet]
        [DisableCors]
        public IActionResult ReadClient(string client_id)
        {
            this.SetNoStore();

            int status = ClientRegistrationProvider.Read(
                client_id, this.GetRegistrationAccessToken(),
                out Dictionary<string, object> ret, out Dictionary<string, string> err);

            if (status == 200)
            {
                return new ObjectResult(ret) { StatusCode = 200 };
            }

            return this.RegistrationError(status, err);
        }

        /// <summary>
        /// 登録を直す（RFC 7592 §2.2。**全置換**）
        /// PUT: /register/{client_id}
        /// </summary>
        /// <param name="client_id">client_id（`registration_client_uri` の末尾）</param>
        /// <returns>成功は 200、誤りは 400 / 401 / 404</returns>
        /// <remarks>
        /// **全置換である**（§2.2）。**省いた項目は消える**ので、
        /// **`GET` で読んで、直して返す**のが前提である（**差分更新は仕様に無い**）。
        /// </remarks>
        [HttpPut]
        [DisableCors]
        public async Task<IActionResult> UpdateClient(string client_id)
        {
            this.SetNoStore();

            string body = "";

            using (StreamReader reader = new StreamReader(Request.Body, Encoding.UTF8))
            {
                body = await reader.ReadToEndAsync();
            }

            //  **取りに行くのは、`registration_access_token` を確かめた後だけ**（#364）。
            //    **認可の無い要求で、OP に外の URL を取りに行かせない**（**無ければ `Update` が `401` で断る**）。
            if (ClientRegistrationProvider.MayWarmUpForUpdate(client_id, this.GetRegistrationAccessToken()))
            {
                //  **本文の `jwks_uri` は、ここで 1 回取りに行く**（#309 の段階 1）。
                //    **この口は async**。**クライアント認証の経路は同期で待てない**ので、
                //    **登録の時点でキャッシュへ載せる**（**取れなければ `Validate` が `400`**）。
                await ClientRegistrationProvider.WarmUpJwksUriAsync(body);

                //  **`sector_identifier_uri` も、ここで 1 回取りに行く**（#364。OIDC Registration 1.0 §5）。
                //    **中身に `redirect_uris` が無ければ・読めなければ、`Validate` が `400`。**
                await ClientRegistrationProvider.WarmUpSectorIdentifierUriAsync(body);
            }

            int status = ClientRegistrationProvider.Update(
                client_id, body, this.GetRegistrationAccessToken(),
                out Dictionary<string, object> ret, out Dictionary<string, string> err);

            if (status == 200)
            {
                return new ObjectResult(ret) { StatusCode = 200 };
            }

            return this.RegistrationError(status, err);
        }

        /// <summary>
        /// 登録を消す（RFC 7592 §2.3）
        /// DELETE: /register/{client_id}
        /// </summary>
        /// <param name="client_id">client_id（`registration_client_uri` の末尾）</param>
        /// <returns>成功は 204（本体なし）、誤りは 401 / 404</returns>
        /// <remarks>
        /// **`204 No Content`**（§2.3 の MUST）。**本体は付けない。**
        /// **消すと、同じ利用者が登録し直せる**（**`Users.ClientID` は空にしない**。
        /// 一意制約に当たるため。**登録の行が無ければ、`Register` が通す**）。
        /// </remarks>
        [HttpDelete]
        [DisableCors]
        public IActionResult DeleteClient(string client_id)
        {
            this.SetNoStore();

            int status = ClientRegistrationProvider.Delete(
                client_id, this.GetRegistrationAccessToken(),
                out Dictionary<string, string> err);

            if (status == 204)
            {
                return new StatusCodeResult(204);
            }

            return this.RegistrationError(status, err);
        }

        #endregion

        #region 部品 (Private)

        /// <summary>registration_access_token を取り出す（RFC 6750 §2.1）</summary>
        /// <returns>トークン（無ければ null。出力しないこと）</returns>
        /// <remarks>
        /// **検証はしない** — **JWT ではなく、登録の行に突き合わせるトークン**である
        /// （`ClientRegistrationProvider` が照合する）。
        /// </remarks>
        private string GetRegistrationAccessToken()
        {
            return AuthenticationHeader.GetCredentials(
                MyHttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization],
                out string bearerToken) ? bearerToken : null;
        }

        /// <summary>
        /// トークンを含む応答が、キャッシュに残らないようにする（#218 と同じ）
        /// </summary>
        private void SetNoStore()
        {
            IHeaderDictionary headers = MyHttpContext.Current.Response.Headers;

            headers[Const.HeaderCacheControl] = Const.CacheControlNoStore;
            headers[Const.HeaderPragma] = Const.PragmaNoCache;
        }

        /// <summary>登録の失敗の応答を作る</summary>
        /// <param name="status">HTTP の状態（400 / 401 / 403 / 404）</param>
        /// <param name="err">error / error_description を持つ辞書（無ければ null）</param>
        /// <returns>IActionResult</returns>
        /// <remarks>
        /// **401 / 403 には `WWW-Authenticate: Bearer` を付ける**（RFC 6750 §3）。
        /// **本文は RFC 7591 §3.2.2 の形**（`error` / `error_description`）である。
        /// </remarks>
        private IActionResult RegistrationError(int status, Dictionary<string, string> err)
        {
            //  **障害対応のため、記録する**（#294）。**クライアントはトークンで識別する口なので、client_id は出さない。**
            Log.Logging.MyOperationTraceForErrorResponse(this.Request.Path.Value, status, err, "");

            if (status == 401 || status == 403)
            {
                //  **`DPoP` スキームで来た要求には、`DPoP` で答える**（RFC 9449 §7.1。#311 の段階 4）。
                string scheme = AuthenticationHeader.GetChallengeScheme(MyHttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization]);

                this.Response.Headers[Const.HeaderWwwAuthenticate] =
                    scheme + " " + Token.CmnEndpoints.GetChallengeParameter(scheme, Const.EndpointRegister, err);

                string nonce = CmnDPoP.NonceForChallenge(scheme == OAuth2AndOIDCConst.DPoP);

                if (nonce != null)
                {
                    this.Response.Headers[OAuth2AndOIDCConst.HttpHeader_DPoPNonce] = nonce;
                }
            }

            if (err == null)
            {
                return new StatusCodeResult(status);
            }

            return new ObjectResult(err) { StatusCode = status };
        }
        
        #endregion

        #endregion

        #region テスト用

        #region 資源

        /// <summary>
        /// テスト用の資源（openid を求めない。#425）
        /// GET・POST: /TestResource
        /// </summary>
        /// <returns>200（client_id・scope）か、401・403（RFC 6750 §3）</returns>
        /// <remarks>
        /// **トークンの照合は `/userinfo` と同じ**（検証・証明書の縛り・DPoP の縛り）で、**`openid` を求めないところだけが違う**。
        /// **`IsLockedDownTestEndpoints` が true なら 404**（経路も張らない。**既定の経路から来ても開かない**）。
        /// </remarks>
        [HttpGet]
        [HttpPost]
        [DisableCors]
        public IActionResult TestResource()
        {
            if (!MultiPurposeAuthSite.Util.Test.TestResource.IsOpen)
            {
                return this.NotFound();
            }

            this.SetNoStore();

            Dictionary<string, string> err = new Dictionary<string, string>();

            if (!AuthenticationHeader.GetAccessToken(
                MyHttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization],
                out string bearerToken, out string authScheme))
            {
                // **トークンが無い**（RFC 6750 §3.1 : エラー コードを付けない）。
                return this.ResourceError(err);
            }

            if (!Token.CmnAccessToken.VerifyAccessToken(bearerToken, out JObject _, out ClaimsIdentity identity))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_token);
                err.Add(OAuth2AndOIDCConst.error_description, "The access token is invalid.");
                return this.ResourceError(err);
            }

            string interactionId = MultiPurposeAuthSite.Util.Test.TestResource.FapiInteractionIdOf(identity,
                MyHttpContext.Current.Request.Headers[Token.CmnEndpoints.HttpHeader_FapiInteractionId]);

            if (interactionId != null)
            {
                this.Response.Headers[Token.CmnEndpoints.HttpHeader_FapiInteractionId] = interactionId;
            }

            //  **証明書に紐づくトークンは、その証明書を提示した要求でしか使えない**（RFC 8705 §3）。
            if (!Token.CmnAccessToken.VerifyCertificateBinding(identity, Request.HttpContext.Connection.ClientCertificate))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_token);
                err.Add(OAuth2AndOIDCConst.error_description, "The access token is bound to a client certificate.");
                return this.ResourceError(err);
            }

            //  **DPoP に縛られたトークンは、その鍵の証明と一緒でしか使えない**（RFC 9449 §7.1）。
            if (!this.VerifyDPoP(identity, bearerToken, authScheme == OAuth2AndOIDCConst.DPoP, out string dpopError))
            {
                err.Add(OAuth2AndOIDCConst.error, dpopError ?? OAuth2AndOIDCConst.invalid_token);
                err.Add(OAuth2AndOIDCConst.error_description,
                    (dpopError == OAuth2AndOIDCConst.use_dpop_nonce)
                        ? "A DPoP proof with a new nonce is required."
                        : "The access token is bound to a DPoP key.");
                return this.ResourceError(err);
            }

            return new ObjectResult(MultiPurposeAuthSite.Util.Test.TestResource.ResponseOf(identity)) { StatusCode = 200 };
        }

        /// <summary>テスト用の資源のエラー応答を作る（RFC 6750 §3。`/userinfo` と同じ形）</summary>
        /// <param name="err">error / error_description を持つ辞書（トークンが無ければ空）</param>
        /// <returns>IActionResult</returns>
        private IActionResult ResourceError(Dictionary<string, string> err)
        {
            int status = (err.Count == 0) ? 401 : Token.CmnEndpoints.GetResourceErrorStatusCode(err);

            Log.Logging.MyOperationTraceForErrorResponse(this.Request.Path.Value, status, err, "");

            string scheme = AuthenticationHeader.GetChallengeScheme(MyHttpContext.Current.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization]);

            this.Response.Headers[Const.HeaderWwwAuthenticate] =
                scheme + " " + Token.CmnEndpoints.GetChallengeParameter(scheme, Const.EndpointTestResource, err);

            string nonce = CmnDPoP.NonceForChallenge(scheme == OAuth2AndOIDCConst.DPoP);

            if (nonce != null)
            {
                this.Response.Headers[OAuth2AndOIDCConst.HttpHeader_DPoPNonce] = nonce;
            }

            if (err.Count == 0)
            {
                return new StatusCodeResult(401);
            }

            return new ObjectResult(err) { StatusCode = status };
        }

        #endregion

        #region Hybrid Flow

        /// <summary>
        /// Hybrid Flowのテスト用エンドポイント
        /// POST: /TestHybridFlow
        /// </summary>
        /// <param name="formData">code</param>
        /// <returns>Dictionary(string, string)</returns>
        [HttpPost]
        // **自己テストの画面（OAuth2ImplicitGrantClient）が jQuery で叩く**（#265）。
        //   **既定では同一オリジン**（OAuth2AuthorizationServerEndpointsRootURI と
        //   OAuth2ClientEndpointsRootURI が同じ値）なので、本来 CORS は要らない。
        //   **2 つを別ホストにした配備では、クロス オリジンになる**ので開けておく。
        //   **この口は IsLockedDownTestEndpoints で経路ごと閉じ、動作の中でも閉じる**（#431）ため、
        //   **本番では、このポリシーも届かない**（ValuesController と同じ扱い）。
        [EnableCors("AllowAllOrigins")]
        public async Task<ActionResult<Dictionary<string, object>>> TestHybridFlow(IFormCollection formData)
        {
            //  **経路だけでなく、ここでも閉じる**（#431）。**既定の経路（`/OAuth2ResourceServer/TestHybridFlow`）からも届くため。**
            //    **`ActionResult<T>` にしたのは 404 を返すため**（開いているときの本文は、以前と同じ辞書）。
            if (Config.IsLockedDownTestEndpoints)
            {
                return this.NotFound();
            }

            // 変数
            string code = formData[OAuth2AndOIDCConst.code];

            // Tokenエンドポイントにアクセス
            Uri tokenEndpointUri = new Uri(
                Config.OAuth2AuthorizationServerEndpointsRootURI + Config.OAuth2TokenEndpoint);

            // 結果を格納する変数。
            Dictionary<string, object> dic = null;

            //  client_Idから、client_secretを取得。
            string client_id = Helper.GetInstance().GetClientIdByName("TestClient");
            string client_secret = Helper.GetInstance().GetClientSecret(client_id);

            // Hybridは、Implicitのredirect_uriを使用
            string redirect_uri
                = Config.OAuth2ClientEndpointsRootURI
                + Config.OAuth2ImplicitGrantClient_Account;

            // Tokenエンドポイントにアクセス
            string response = await SelfTestWebApi.GetAccessTokenByCodeAsync(tokenEndpointUri, client_id, client_secret, redirect_uri, code, "");
            dic = JsonConvert.DeserializeObject<Dictionary<string, object>>(response);

            // UserInfoエンドポイントにアクセス
            dic = JsonConvert.DeserializeObject<Dictionary<string, object>>(
                await SelfTestWebApi.GetUserInfoAsync((string)dic[OAuth2AndOIDCConst.AccessToken]));

            return dic;
        }

        #endregion

        #endregion
    }
}