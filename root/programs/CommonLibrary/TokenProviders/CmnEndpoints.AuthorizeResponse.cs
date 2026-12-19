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
//* クラス名        ：CmnEndpoints
//* クラス日本語名  ：CmnEndpoints（ライブラリ）の 認可エンドポイント（応答の組み立て）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/29  玄人 幸道         新規（CmnEndpoints.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         ログの文言を経路に合わせ、using を整理した（#294）
//*  2026/10/31  玄人 幸道         認可ログの User Account は、利用者名で引く（GetClientIdByUserName。#294）
//*  2026/11/10  玄人 幸道         id_token の生成に pfx を渡さないようにした（鍵は SigningKeys から引く。#352）
//*  2026/11/10  玄人 幸道         暗号化した id_token の中の JWS の alg を、/token と同じ決め方にした（#355）
//*  2026/11/11  玄人 幸道         at_hash は access token を返すときだけ付け、response_type=id_token ではクレームを id_token に入れるようにした（#360）
//*  2026/11/21  玄人 幸道         ConsumeRequestObject を、redirect_uri へエラーを返すコントローラから呼べるようにした（#420）
//*  2026/12/07  玄人 幸道         認可エンドポイントで出すコードかを、コードの生成に渡すようにした（fapi2 の寿命の上限。#471）
//*  2026/12/10  玄人 幸道         預けた request_uri を使い切れなかった要求（同時に来た 2 つ目以降）には、認可コード・トークンを返さないようにした（#520）
//*  2026/12/20  玄人 幸道         出したアクセス トークンの範囲を、scope から読むようにした（#589）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Security.Claims;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>CmnEndpoints（認可エンドポイント（応答の組み立て））</summary>
    public partial class CmnEndpoints
    {
        #region AuthZ(N)Endpoint

        #region Create Response

        #region ConsumeRequestObject

        /// <summary>
        /// 認可応答を作り終えた Request Object を消す（ワンタイム化）（#188 の段階 2）
        /// </summary>
        /// <param name="queryString">認可リクエストのクエリ文字列（request_uri が在れば消す）</param>
        /// <returns>**この要求が使い切れたか**（request_uri が無ければ true。ほかの要求が先に消していたら false。#520）</returns>
        /// <remarks>
        /// **1 回の認可の中では、同じ request_uri を何度も読む。**
        /// 同意画面（Controller）、コードの生成（AuthorizationCodeProvider）と続くため、
        /// **最初の読み取りで消すと、その認可自体が壊れる。**
        /// そこで**認可応答を作り終えた時点**（ここ）で消し、
        /// **2 回目の認可要求には使えない**ようにする。
        ///
        /// 消し忘れても期限で無効になる（#188 の段階 1）。ここは**使い回しを断つ**ためのもの。
        ///
        /// **`redirect_uri` へエラーを返すとき（拒否の `access_denied`、`prompt=none` の `login_required` など）も消す**
        /// （コントローラの `AuthorizeErrorResponse` から呼ぶ。#420）。**RP へ結果を返した時点で、その認可は終わっている**
        /// （RFC 9126 §4・§7.3 の使い切り、FAPI 2.0 Security Profile §5.3.2.2 NOTE 3 の「認可の時点で効かせる」）。
        /// **エラー画面で止めるとき（RP へ何も返さないとき）と、サインインの画面へ送るときは消さない**（利用者が開き直せるように）。
        ///
        /// **消せなかったら false を返す**（ほかの要求が先に使い切った。#520）。**false なら、呼び出し元は認可コード・トークンを返さない。**
        /// </remarks>
        public static bool ConsumeRequestObject(NameValueCollection queryString)
        {
            if (queryString == null)
            {
                return true;
            }

            string request_uri = queryString[OAuth2AndOIDCConst.request_uri];

            if (string.IsNullOrEmpty(request_uri))
            {
                return true;
            }

            //  **消せた 1 つだけが、認可応答を返してよい**（#520。RFC 9126 §4・§7.3）。
            //    **同じ request_uri の要求が同時に来ると、どれも読めてしまう**（1 回の認可の中で何度も読むので、先に消せない）。
            return RequestObjectProvider.Delete(
                request_uri.Replace(OAuth2AndOIDCConst.UrnRequestUriBase, ""));
        }

        #endregion

        #region CreateCodeInAuthZNRes

        /// <summary>CreateCodeInAuthZNRes</summary>
        /// <param name="identity">ClaimsIdentity</param>
        /// <param name="queryString">NameValueCollection</param>
        /// <param name="client_id">string</param>
        /// <param name="state">string</param>
        /// <param name="scopes">string</param>
        /// <param name="claims">JObject</param>
        /// <param name="nonce">string</param>
        /// <param name="viaAuthorizationEndpoint">
        /// 認可エンドポイントで出すコードか（**CIBA・デバイスの認可は false**。fapi2 の寿命の上限を当てるかを決める。#471）
        /// </param>
        /// <returns>code</returns>
        public static string CreateCodeInAuthZNRes(
            ClaimsIdentity identity, NameValueCollection queryString,
            string client_id, string state, IEnumerable<string> scopes, JObject claims, string nonce,
            bool viaAuthorizationEndpoint)
        {
            // ClaimsIdentityに、その他、所定のClaimを追加する。
            // scopes_supported に無いスコープと、クライアントに許されていないスコープは発行しない（#198）
            Helper.AddClaim(identity, client_id, Helper.FilterSupportedScopes(scopes, client_id), claims, nonce);

            // Codeの生成
            string code = AuthorizationCodeProvider.Create(identity, queryString, client_id, viaAuthorizationEndpoint);

            // 使い終わった Request Object を消す（ワンタイム化。#188 の段階 2）
            //   **消せなければ、コードを返さない**（ほかの要求が先に使い切った。#520）。
            //   **作ったコードは誰にも渡らない**ので、期限で消えるに任せる。
            if (!CmnEndpoints.ConsumeRequestObject(queryString))
            {
                return null;
            }

            // オペレーション・トレース・ログ出力
            string name = Helper.GetInstance().GetClientName(client_id);
            Logging.MyOperationTrace(string.Format(
                "{0}({1}) passed the authorization endpoint of Authorization Code by {2}({3}).",
                client_id, name,                                                        // Client Account
                Helper.GetInstance().GetClientIdByUserName(identity.Name), identity.Name)); // User Account

            return code;
        }

        #endregion

        #region ReturnsAccessToken

        /// <summary>認可エンドポイントから access token を返す response_type か（#360）</summary>
        /// <param name="response_type">response_type</param>
        /// <returns>`token` を含むなら true</returns>
        private static bool ReturnsAccessToken(string response_type)
        {
            return Array.IndexOf((response_type ?? "").ToLower().Split(' '),
                OAuth2AndOIDCConst.ImplicitResponseType) != -1;
        }

        #endregion

        #region CreateAuthZRes4ImplicitFlow

        /// <summary>CreateAuthZRes4ImplicitFlow</summary>
        /// <param name="identity">ClaimsIdentity</param>
        /// <param name="queryString">NameValueCollection</param>
        /// <param name="response_type">string</param>
        /// <param name="client_id">string</param>
        /// <param name="state">string</param>
        /// <param name="scopes">IEnumerable(string)</param>
        /// <param name="claims">JObject</param>
        /// <param name="nonce">string</param>
        /// <param name="access_token">out string</param>
        /// <param name="id_token">out string</param>
        public static void CreateAuthZRes4ImplicitFlow(
            ClaimsIdentity identity, NameValueCollection queryString, string response_type,
            string client_id, string state, IEnumerable<string> scopes, JObject claims, string nonce,
            out string access_token, out string id_token)
        {
            string jwkString = "";

            access_token = ""; // 初期化
            id_token = "";     // 初期化

            if (Config.EnableImplicitGrantType)
            {
                #region CheckClientMode

                // このフローが認められるか？
                Dictionary<string, string> err = new Dictionary<string, string>();
                if (CmnEndpoints.CheckClientMode(client_id,
                    ClientModePolicy.Flow.Implicit, ClientModePolicy.Proof.None,
                    out OAuth2AndOIDCEnum.ClientMode _, out jwkString, out err))
                {
                    // 継続可
                }
                else
                {
                    // 継続不可
                    // err設定済み
                    return;
                }

                #endregion

                #region Token発行

                // ClaimsIdentityに、その他、所定のClaimを追加する。
                // scopes_supported に無いスコープと、クライアントに許されていないスコープは発行しない（#198）
                Helper.AddClaim(identity, client_id, Helper.FilterSupportedScopes(scopes, client_id), claims, nonce);

                // **登録された署名 alg**（#129 の段階 2）
                string signingAlg = Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id);

                // AccessTokenの生成
                access_token = CmnAccessToken.CreateFromClaims(
                	client_id, identity.Name, identity.Claims,
                    DateTimeOffset.Now.AddMinutes(Config.OAuth2AccessTokenExpireTimeSpanFromMinutes.TotalMinutes), signingAlg);

                JObject jObj = (JObject)JsonConvert.DeserializeObject(
                    CustomEncode.ByteToString(CustomEncode.FromBase64UrlString(
                        access_token.Split('.')[1]), CustomEncode.us_ascii));

                // id_token
                if (response_type.IndexOf(OAuth2AndOIDCConst.IDToken) != -1)
                {
                    //  **access token を返すときだけ at_hash を付ける**（#360）。
                    //    **`response_type=id_token` は access token を返さない**ので、at_hash を付けない
                    //    （OIDC Core 1.0 §3.2.2.10「it MAY NOT be used when no Access Token is issued」）。
                    //    **以前は付けていた**（id_token を、返さない access token から作るため、値は在った）。
                    //    **代わりに、scope のクレームを id_token に入れる**（OIDC Core 1.0 §5.4。UserInfo を引く access token が無い）。
                    bool returnsAccessToken = CmnEndpoints.ReturnsAccessToken(response_type);

                    //  **範囲は `scope` から読む**（独自の `scopes` は読まない。#589）。
                    foreach (string s in CmnAccessToken.ScopesOf(jObj))
                    {
                        if (s == OAuth2AndOIDCConst.Scope_Openid)
                        {
                            // **access_token に揃える**（#129 の段階 2）。
                            //   **鍵は alg から引く**（#129 の段階 3。#352 で pfx の引数を消した）。
                            //   **暗号化するなら、登録が無ければ ES256**（#355。`/token` と同じ決め方）。
                            id_token = CmnIdToken.ChangeToIdTokenFromAccessToken(
                                access_token, "", state, // c_hash, は Implicit Flow で生成不可
                                returnsAccessToken
                                    ? HashClaimType.AtHash | HashClaimType.SHash : HashClaimType.SHash,
                                jwkString, string.IsNullOrEmpty(jwkString)
                                    ? signingAlg : CmnIdToken.SigningAlgForEncrypted(client_id),
                                !returnsAccessToken);
                        }
                    }
                }

                // 使い終わった Request Object を消す（ワンタイム化。#188 の段階 2）
                //   **消せなければ、トークンを返さない**（ほかの要求が先に使い切った。#520）。
                if (!CmnEndpoints.ConsumeRequestObject(queryString))
                {
                    access_token = null;
                    id_token = null;
                    return;
                }

                // オペレーション・トレース・ログ出力
                string name = Helper.GetInstance().GetClientName(client_id);
                Logging.MyOperationTrace(string.Format(
                    "{0}({1}) passed the authorization endpoint of Implicit by {2}({3}).",
                    client_id, name,                                                        // Client Account
                    Helper.GetInstance().GetClientIdByUserName(identity.Name), identity.Name)); // User Account

                #endregion
            }
        }

        #endregion

        #region CreateAuthNRes4HybridFlow

        /// <summary>CreateAuthNRes4HybridFlow</summary>
        /// <param name="identity">ClaimsIdentity</param>
        /// <param name="queryString">NameValueCollection</param>
        /// <param name="response_type">string（at_hash を付けるかを決める。#360）</param>
        /// <param name="client_id">string</param>
        /// <param name="state">string</param>
        /// <param name="scopes">IEnumerable(string)</param>
        /// <param name="claims">JObject</param>
        /// <param name="nonce">string</param>
        /// <param name="access_token">out string</param>
        /// <param name="id_token">out string</param>
        /// <returns></returns>
        public static string CreateAuthNRes4HybridFlow(
            ClaimsIdentity identity, NameValueCollection queryString, string response_type,
            string client_id, string state, IEnumerable<string> scopes, JObject claims, string nonce,
            out string access_token, out string id_token)
        {
            string code = "";
            string jwkString = "";

            access_token = ""; // 初期化
            id_token = "";     // 初期化

            #region CheckClientMode

            // ★ 未実装
            // TokenBinding を実装するなら、証明（ClientModePolicy.Proof）の 1 つとして扱う。
            //   いまは証明なし（Proof.None）で判定する（#224）。

            // このフローが認められるか？（経路 × 証明 → ClientModePolicy の表で引く。#224）
            Dictionary<string, string> err = new Dictionary<string, string>();
            if (CmnEndpoints.CheckClientMode(client_id,
                ClientModePolicy.Flow.Hybrid, ClientModePolicy.Proof.None,
                out OAuth2AndOIDCEnum.ClientMode clientMode, out jwkString, out err))
            {
                // 継続可
            }
            else
            {
                // 継続不可
                return "";
            }

            #endregion

            #region Token発行

            // ClaimsIdentityに、その他、所定のClaimを追加する。
            // scopes_supported に無いスコープと、クライアントに許されていないスコープは発行しない（#198）
            Helper.AddClaim(identity, client_id, Helper.FilterSupportedScopes(scopes, client_id), claims, nonce);

            // Codeの生成
            code = AuthorizationCodeProvider.Create(identity, queryString, client_id, true);

            string tokenPayload = AuthorizationCodeProvider.GetAccessTokenPayload(code);

            // ★ 必要に応じて、scopeを調整する。

            // access_token
            // **クレームは、登録された種別（clientMode）で書く**（#220）。
            //   経路や証明（ClientModePolicy の表。#224）は、トークンの名乗りには使わない。
            access_token = CmnAccessToken.ProtectFromPayload(
            	client_id, tokenPayload,
                DateTimeOffset.Now.Add(Config.OAuth2AccessTokenExpireTimeSpanFromMinutes),
                null, clientMode, out string aud, out string sub,
                // **登録された署名 alg で署名する**（#129 の段階 2）
                Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id));

            // Client認証のclient_idとToken類のaudをチェック
            if (client_id != aud) { throw new Exception("[client_id != aud]"); }

            JObject jObj = (JObject)JsonConvert.DeserializeObject(
                            CustomEncode.ByteToString(CustomEncode.FromBase64UrlString(
                                access_token.Split('.')[1]), CustomEncode.us_ascii));

            // id_token
            //  **範囲は `scope` から読む**（独自の `scopes` は読まない。#589）。
            foreach (string s in CmnAccessToken.ScopesOf(jObj))
            {
                if (s == OAuth2AndOIDCConst.Scope_Openid)
                {
                    // **access_token に揃える**（#129 の段階 2）。
                    //   **鍵は alg から引く**（#129 の段階 3。#352 で pfx の引数を消した）。
                    string signingAlg = Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id);

                    //   **暗号化するなら、登録が無ければ ES256**（#355。`/token` と同じ決め方）。
                    //   **access token を返すとき（`code id_token token`）だけ at_hash を付ける**（#360）。
                    //   **`code id_token` は access token を認可エンドポイントから返さない**ので付けない
                    //   （OIDC Core 1.0 §3.3.2.11 では、この形の at_hash は任意。**付けていた値は返さない access token のもの**で、
                    //   トークン エンドポイントの access token とも別の値なので、RP は突き合わせられない）。
                    id_token = CmnIdToken.ChangeToIdTokenFromAccessToken(
                        access_token, code, state, // at_hash, c_hash, s_hash
                        CmnEndpoints.ReturnsAccessToken(response_type)
                            ? HashClaimType.AtHash | HashClaimType.CHash | HashClaimType.SHash
                            : HashClaimType.CHash | HashClaimType.SHash,
                        jwkString, string.IsNullOrEmpty(jwkString)
                            ? signingAlg : CmnIdToken.SigningAlgForEncrypted(client_id));
                }
            }

            // 使い終わった Request Object を消す（ワンタイム化。#188 の段階 2）
            //   **消せなければ、コード・トークンを返さない**（ほかの要求が先に使い切った。#520）。
            if (!CmnEndpoints.ConsumeRequestObject(queryString))
            {
                access_token = null;
                id_token = null;
                return null;
            }

            // オペレーション・トレース・ログ出力
            string name = Helper.GetInstance().GetClientName(client_id);
            Logging.MyOperationTrace(string.Format(
                "{0}({1}) passed the authorization endpoint of Hybrid by {2}({3}).",
                client_id, name,                                         // Client Account
                PPIDExtension.GetUserNameFromSub(client_id, sub), sub)); // User Account (PPID化により...)

            #endregion

            return code;
        }

        #endregion

        #endregion

        #endregion
    }
}