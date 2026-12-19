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
//* クラス名        ：CmnAccessToken
//* クラス日本語名  ：CmnAccessToken の 作る（Claims・認可コード・預けた payload から）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/31  玄人 幸道         新規（CmnAccessToken.cs から partial に分割。#294）
//*  2026/10/31  玄人 幸道         auth_time を数値（秒）に。Claims 経由でも claims を拾う。コメント（#294）
//*  2026/11/01  玄人 幸道         使われていない IssuedTokenProvider への書き込みを外した（発行した access_token を保存するだけで、どこからも読まれていなかった。#321）
//*  2026/11/06  玄人 幸道         Open棟梁 の OAuth2AndOIDCConst に在る名前は、そちらを使うようにした（OpenTouryo#663。#337）
//*  2026/11/09  玄人 幸道         CreateFromClaims（client_credentials・ROPC・JWT Bearer）でも、提示された証明書でトークンを縛る（#346）
//*  2026/11/10  玄人 幸道         access_token の email / phone のクレームも、値が無ければ出さない（userinfo とそろえた。#354）
//*  2026/11/23  玄人 幸道         CreatePayloadForCode に認可の ID を書けるようにした（#421）
//*  2026/12/15  玄人 幸道         利用者名を渡さないトークン（client_credentials・JWT Bearer）に、利用者の関わらないトークンの印を書く（RFC 9700 §4.15.1。#544）
//*  2026/12/19  玄人 幸道         アクセス トークンに client_id・scope のクレームを書くようにした（RFC 9068 §2.2・§2.2.3。#584）
//*  2026/12/20  玄人 幸道         資源の側の検証（AddClaims）で、範囲を scope から読むようにした（ScopesOf を足した。#589）
//*  2026/12/20  玄人 幸道         アクセス トークンと預ける payload から独自の scopes を消し、範囲を scope だけで持つようにした（#589）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
#if NETFX
using MultiPurposeAuthSite.Entity;
#else
using MultiPurposeAuthSite;
#endif
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Security.Jwt;
using Touryo.Infrastructure.Public.FastReflection;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>CmnAccessToken（作る（Claims・認可コード・預けた payload から））</summary>
    public partial class CmnAccessToken
    {
        #region Create

        #region Claims経由

        /// <summary>CreateFromClaims</summary>
        /// <param name="clientId">string</param>
        /// <param name="userName">string</param>
        /// <param name="identityClaims">IEnumerable(Claim)</param>
        /// <param name="expiresUtc">DateTimeOffset</param>
        /// <param name="alg">署名アルゴリズム（既定は RS256。#129 の段階 2）</param>
        /// <param name="jkt">DPoP の鍵の指紋（#311 の段階 1。無ければ空）</param>
        /// <param name="x509">トークンを縛るクライアント証明書（#346。無ければ null）</param>
        /// <returns>JWT文字列</returns>
        public static string CreateFromClaims(
            string clientId, string userName,
            IEnumerable<Claim> identityClaims, DateTimeOffset expiresUtc,
            string alg = JwtConst.RS256, string jkt = null, X509Certificate2 x509 = null)
        {
            string jti = Guid.NewGuid().ToString("N");
            string json = "";
            string audience = "";

            #region ClaimSetの生成

            Dictionary<string, object> tokenClaimSet = new Dictionary<string, object>();
            List<string> scopes = new List<string>();
            string auth_time = null;
            string claims = null;
            string sid = null;

            // カスタムクレームは含めない。
            //bool haveRoles = false;
            //List<string> roles = new List<string>();

            foreach (Claim c in identityClaims)
            {
                if (c.Type == OAuth2AndOIDCConst.UrnIssuerClaim)
                {
                    tokenClaimSet.Add(OAuth2AndOIDCConst.iss, c.Value);
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnAudienceClaim)
                {
                    audience = c.Value;
                    tokenClaimSet.Add(OAuth2AndOIDCConst.aud, c.Value);
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnScopesClaim)
                {
                    scopes.Add(c.Value);
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnNonceClaim)
                {
                    tokenClaimSet.Add(OAuth2AndOIDCConst.nonce, c.Value);
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnAuthTimeClaim)
                {
                    auth_time = c.Value;
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnClaimsClaim)
                {
                    //  **claims パラメタ（OIDC Core 5.5）**（#294）。
                    //    **以前は拾っておらず**、Implicit / Hybrid で要求された claims が載らなかった
                    //    （`CreatePayloadForCode` は拾っていた）。
                    claims = c.Value;
                }
                else if (c.Type == Const.UrnSidClaim)
                {
                    //  **sid（OP のセッションの識別子。#310 の段階 1）**
                    sid = c.Value;
                }
            }

            // PPID対応
            //   **aud が無ければ空として扱う**（#294。以前は KeyNotFoundException）。
            ApplicationUser user = null;
            string sub = PPIDExtension.GetSubForOIDC(audience, userName, out user);

            // sub
            tokenClaimSet.Add(OAuth2AndOIDCConst.sub, sub);

            //  **利用者名を渡さないトークン（client_credentials・JWT Bearer）には、印を書く**（#544）。
            //    **sub はクライアントの識別の名前**で、ほかの利用者の `Users.Id` と同じ文字列になりうる（利用者名は利用者が決める）。
            //    **資源の側は、印があれば利用者を引かない**（`CmnAccessToken.Verify`。RFC 9700 §4.15.1）。
            if (string.IsNullOrEmpty(userName))
            {
                tokenClaimSet.Add(Const.ClientTokenClaim, true);
            }

            //  **範囲は `scope`（空白区切り）だけで持つ**（下の `AddClientIdAndScope`。RFC 9068 §2.2.3）。
            //    **以前は独自の `scopes`（配列）も書いていた**（#584 までは `scopes` だけ）。**#589 で消した。**

            // auth_time（**JSON の数値**。OIDC Core §2。#294）
            long? authTime = CmnAccessToken.ToNumericDate(auth_time);
            if (authTime != null)
                tokenClaimSet.Add(OAuth2AndOIDCConst.auth_time, authTime.Value);

            // sid（#310 の段階 1）
            //   **id_token に出すためには、ここ（access_token）を通る必要が在る**
            //   （`CmnIdToken.ChangeToIdTokenFromAccessToken` が access_token の
            //   クレーム集合から id_token を作るため）。
            //   **クライアントごとに別の値**なので、**RP 同士の突き合わせには使えない。**
            if (!string.IsNullOrEmpty(sid))
                tokenClaimSet.Add(OAuth2AndOIDCConst.sid, sid);

            // claims（`CreatePayloadForCode` と同じ形で載せる。#294）
            if (!string.IsNullOrEmpty(claims))
                tokenClaimSet.Add(OAuth2AndOIDCConst.claims, JObject.Parse(claims));

            // client_id・scope（RFC 9068 §2.2・§2.2.3。#584）
            CmnAccessToken.AddClientIdAndScope(tokenClaimSet, audience, scopes);

            tokenClaimSet.Add(OAuth2AndOIDCConst.jti, jti);
            // exp/nbf/iat は NumericDate（RFC 7519 2章）＝JSONの数値。文字列にしない。
            tokenClaimSet.Add(OAuth2AndOIDCConst.exp, expiresUtc.ToUnixTimeSeconds());
            tokenClaimSet.Add(OAuth2AndOIDCConst.nbf, DateTimeOffset.Now.ToUnixTimeSeconds());
            tokenClaimSet.Add(OAuth2AndOIDCConst.iat, DateTimeOffset.Now.ToUnixTimeSeconds());

            // scope値によって、返す値を変更する。
            foreach (string scope in scopes)
            {
                if (user != null)
                {
                    //  **scope は大文字小文字を区別する**（RFC 6749 §3.3）。`ToLower` しない（#294）
                    switch (scope)
                    {
                        #region OpenID Connect

                        case OAuth2AndOIDCConst.Scope_Profile:
                            // **返す項目は設定で決まる**（#230。UserClaims）。
                            UserClaims.AddClaims(tokenClaimSet, user, OAuth2AndOIDCConst.Scope_Profile);
                            break;
                        case OAuth2AndOIDCConst.Scope_Email:
                        case OAuth2AndOIDCConst.Scope_Phone:
                            // **値が無ければ、名前ごと出さない**（userinfo と同じ部品。#354）。
                            UserClaims.AddContactClaims(tokenClaimSet, user, scope);
                            break;
                        case OAuth2AndOIDCConst.Scope_Address:
                            // **返す項目は設定で決まる**（#230。UserClaims）。
                            UserClaims.AddClaims(tokenClaimSet, user, OAuth2AndOIDCConst.Scope_Address);
                            break;

                        #endregion
                    }
                }
            }

            //  **鍵に縛る**（DPoP は #311 の段階 1、mTLS は #346）。**書く値は `WriteCnf` と同じ**（RFC 8705 §3.1 / RFC 9449 §6）。
            //    **以前は mTLS の `cnf` を書いていなかった**（証明書を受けていなかった）ので、
            //    **client_credentials・ROPC・JWT Bearer のトークンは、`tls_client_auth` で認証しても縛られなかった。**
            if (x509 != null || !string.IsNullOrEmpty(jkt))
            {
                Dictionary<string, object> cnf = new Dictionary<string, object>();

                if (x509 != null)
                {
                    cnf.Add(OAuth2AndOIDCConst.x5t + CmnAccessToken.S256,
                        CmnAccessToken.ComputeCertificateThumbprint(x509));
                }

                if (!string.IsNullOrEmpty(jkt))
                {
                    cnf.Add(OAuth2AndOIDCConst.jkt, jkt);
                }

                tokenClaimSet.Add(OAuth2AndOIDCConst.cnf, cnf);
            }

            json = JsonConvert.SerializeObject(tokenClaimSet);

            #endregion

            #region JWS化

            // **登録された alg で署名する**（#129 の段階 2）。鍵の選択は SelectJwsForSigning が持つ。
            JWS jws = CmnAccessToken.SelectJwsForSigning(alg);

            // 署名
            return jws.Create(json);

            #endregion
        }

        #endregion

        #region Code経由

        /// <summary>CreatePayloadForCode</summary>
        /// <param name="identity">ClaimsIdentity</param>
        /// <param name="issuedUtc">DateTimeOffset</param>
        /// <param name="authorizationId">認可の ID（`Const.AuthorizationIdClaim` に書く。空なら書かない。#421）</param>
        /// <returns>Jwt AccessTokenのPayload部</returns>
        public static string CreatePayloadForCode(ClaimsIdentity identity, DateTimeOffset issuedUtc, string authorizationId = null)
        {
            // チェック
            if (identity == null)// || issuedUtc == null)
            {
                throw new ArgumentNullException();
            }

            Dictionary<string, object> tokenClaimSet = new Dictionary<string, object>();
            List<string> scopes = new List<string>();
            string auth_time = null;
            string claims = null;
            string sid = null;

            // カスタムクレームは含めない。
            //bool haveRoles = false;
            //List<string> roles = new List<string>();

            foreach (Claim c in identity.Claims)
            {
                if (c.Type == OAuth2AndOIDCConst.UrnIssuerClaim)
                {
                    tokenClaimSet.Add(OAuth2AndOIDCConst.iss, c.Value);
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnAudienceClaim)
                {
                    tokenClaimSet.Add(OAuth2AndOIDCConst.aud, c.Value);
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnScopesClaim)
                {
                    scopes.Add(c.Value);
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnNonceClaim)
                {
                    tokenClaimSet.Add(OAuth2AndOIDCConst.nonce, c.Value);
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnAuthTimeClaim)
                {
                    auth_time = c.Value;
                }
                else if (c.Type == OAuth2AndOIDCConst.UrnClaimsClaim)
                {
                    claims = c.Value;
                }
                else if (c.Type == Const.UrnSidClaim)
                {
                    //  **sid（OP のセッションの識別子。#310 の段階 1）**
                    sid = c.Value;
                }
            }

            // PPID対応
            ApplicationUser user = null;
            string sub = PPIDExtension.GetSubForOIDC(
                (string)tokenClaimSet[OAuth2AndOIDCConst.aud], identity.Name, out user);

            // sub
            tokenClaimSet.Add(OAuth2AndOIDCConst.sub, sub);

            // scope（**空白区切りの文字列**。RFC 9068 §2.2.3。値が無ければ書かない。#589）
            //   **以前は独自の `scopes`（配列）で預けていた。** 配備の前に預けた認可コード・refresh_token（`scopes` しか無い）は考えない（人の判断）。
            string scope = string.Join(" ", scopes.Where(x => !string.IsNullOrEmpty(x)));
            if (!string.IsNullOrEmpty(scope))
                tokenClaimSet.Add(OAuth2AndOIDCConst.scope, scope);

            // auth_time（**JSON の数値**。OIDC Core §2。#294）
            long? authTime = CmnAccessToken.ToNumericDate(auth_time);
            if (authTime != null)
                tokenClaimSet.Add(OAuth2AndOIDCConst.auth_time, authTime.Value);

            // sid（#310 の段階 1）
            if (!string.IsNullOrEmpty(sid))
                tokenClaimSet.Add(OAuth2AndOIDCConst.sid, sid);

            // claims
            if (!string.IsNullOrEmpty(claims)) tokenClaimSet.Add(
                OAuth2AndOIDCConst.claims, JObject.Parse(claims));

            // 認可の ID（#421。**認可コードが再利用されたら、この値でまとめて失効させる**）
            if (!string.IsNullOrEmpty(authorizationId))
                tokenClaimSet.Add(Const.AuthorizationIdClaim, authorizationId);

            // この時点では空にしておく。
            tokenClaimSet.Add(OAuth2AndOIDCConst.exp, "");
            tokenClaimSet.Add(OAuth2AndOIDCConst.nbf, "");
            tokenClaimSet.Add(OAuth2AndOIDCConst.iat, "");
            tokenClaimSet.Add(OAuth2AndOIDCConst.jti, "");

            return JsonConvert.SerializeObject(tokenClaimSet);
        }

        #endregion

        #region ProtectFromPayload

        /// <summary>ProtectFromPayload</summary>
        /// <param name="clientId">string</param>
        /// <param name="access_token_payload">AccessTokenのPayload</param>
        /// <param name="expiresUtc">DateTimeOffset</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="clientMode">クライアントに登録された ClientMode（クレームに書く。#220 / #224）</param>
        /// <param name="audience">out string</param>
        /// <param name="subject">out string</param>
        /// <param name="alg">string</param>
        /// <param name="jkt">DPoP の鍵の指紋（#311 の段階 1。無ければ空）</param>
        /// <returns>AccessToken</returns>
        public static string ProtectFromPayload(
            string clientId, string access_token_payload,
            DateTimeOffset expiresUtc, X509Certificate2 x509,
            OAuth2AndOIDCEnum.ClientMode clientMode,
            out string audience, out string subject, string alg = JwtConst.RS256,
            string jkt = null)
        {
            string jti = Guid.NewGuid().ToString("N");
            string json = "";
            //string audience = "";

            #region JSON編集

            // access_token_payload の JObject化
            JObject payload = (JObject)JsonConvert.DeserializeObject(access_token_payload);

            // 読取
            audience = (string)payload[OAuth2AndOIDCConst.aud];
            subject = (string)payload[OAuth2AndOIDCConst.sub];
            
            //// claimsからid_tokeの内容を削除する。 -> 消すとCmnIdToken側で取得不可
            //JObject claims = (JObject)payload[OAuth2AndOIDCConst.claims];
            //if (claims != null)
            //{
                
            //    claims.Remove(OAuth2AndOIDCConst.claims_id_token);
            //    payload[OAuth2AndOIDCConst.claims] = claims;
            //}

            // 書込１
            payload[OAuth2AndOIDCConst.jti] = jti;
            // exp/nbf/iat は NumericDate（RFC 7519 2章）＝JSONの数値。文字列にしない。
            payload[OAuth2AndOIDCConst.exp] = expiresUtc.ToUnixTimeSeconds();
            payload[OAuth2AndOIDCConst.nbf] = DateTimeOffset.Now.ToUnixTimeSeconds();
            payload[OAuth2AndOIDCConst.iat] = DateTimeOffset.Now.ToUnixTimeSeconds();
            
            // **auth_time を数値にする**（#294）。**預けた refresh_token の payload には、以前の文字列が残っている。**
            if (payload[OAuth2AndOIDCConst.auth_time] != null
                && payload[OAuth2AndOIDCConst.auth_time].Type == JTokenType.String)
            {
                long? authTime = CmnAccessToken.ToNumericDate((string)payload[OAuth2AndOIDCConst.auth_time]);

                if (authTime == null)
                {
                    payload.Remove(OAuth2AndOIDCConst.auth_time);
                }
                else
                {
                    payload[OAuth2AndOIDCConst.auth_time] = authTime.Value;
                }
            }

            // 書込２
            // - client_id・scope（RFC 9068 §2.2・§2.2.3。#584）
            //   **`client_id` は預けた payload（認可コード・refresh_token）には書かず、署名する直前に書く**（保管する値を長くしない。#514）。
            //   **範囲は、預けた payload の `scope` から読む**（#589。以前は独自の `scopes`）。
            {
                List<string> scopes = CmnAccessToken.ScopesOf(payload);

                Dictionary<string, object> added = new Dictionary<string, object>();
                CmnAccessToken.AddClientIdAndScope(added, audience, scopes);
                payload.Remove(OAuth2AndOIDCConst.client_id);
                payload.Remove(OAuth2AndOIDCConst.scope);
                foreach (KeyValuePair<string, object> kv in added)
                {
                    payload[kv.Key] = JToken.FromObject(kv.Value);
                }
            }

            // - cnf
            CmnAccessToken.WriteCnf(payload, x509, jkt);

            if (clientMode == OAuth2AndOIDCEnum.ClientMode.normal)
            {
                // ...
            }
            else if (clientMode == OAuth2AndOIDCEnum.ClientMode.device)
            {
                // - device
                payload["device"] = clientMode.ToStringByEmit();
            }
            else // fapi1, fapi2, fapi_ciba
            {
                // - fapi
                payload[OAuth2AndOIDCConst.fapi] = clientMode.ToStringByEmit();
            }

            json = JsonConvert.SerializeObject(payload);

            #endregion

            #region JWS化

            // **登録された alg で署名する**（#129 の段階 2）。鍵の選択は SelectJwsForSigning が持つ。
            JWS jws = CmnAccessToken.SelectJwsForSigning(alg);

            // 署名
            return jws.Create(json);

            #endregion
        }

        #endregion

        #endregion

        #region private

        #region AddClientIdAndScope

        /// <summary>RFC 9068 の client_id・scope のクレームを書く（#584）</summary>
        /// <param name="tokenClaimSet">書く先</param>
        /// <param name="audience">トークンの aud（client_id。#288）</param>
        /// <param name="scopes">許された scope の並び</param>
        /// <remarks>
        /// | クレーム | 原典 | 値 |
        /// |---|---|---|
        /// | `client_id` | RFC 9068 §2.2（REQUIRED。RFC 8693 §4.3） | トークンを要求したクライアントの識別子。**MPAS は `aud` に `client_id` を入れる**（#288）ので、同じ値 |
        /// | `scope` | RFC 9068 §2.2.3（要求に scope があれば SHOULD。RFC 8693 §4.2） | 許された scope を空白でつないだ文字列 |
        ///
        /// - **以前は `client_id` が無く、範囲は独自の `scopes`（配列）だけだった**（#584）。RFC 9068 に沿った資源サーバは、クライアントを特定できなかった
        /// - **範囲は `scope` だけで持つ**（#589 で独自の `scopes` を消した。資源サーバは `scope` を読む。Open棟梁 は OpenTouryo#838 の版から読む）
        /// - **値が無ければ、名前ごと書かない**（#354 と同じ）
        /// - **`id_token` には写さない**（`CmnIdToken.ChangeToIdTokenFromAccessToken` が残す名前に入れていない）
        /// </remarks>
        private static void AddClientIdAndScope(
            Dictionary<string, object> tokenClaimSet, string audience, IEnumerable<string> scopes)
        {
            if (!string.IsNullOrEmpty(audience))
            {
                tokenClaimSet[OAuth2AndOIDCConst.client_id] = audience;
            }

            string scope = string.Join(" ", scopes.Where(x => !string.IsNullOrEmpty(x)));
            if (!string.IsNullOrEmpty(scope))
            {
                tokenClaimSet[OAuth2AndOIDCConst.scope] = scope;
            }
        }

        #endregion

        #region ScopesOf

        /// <summary>アクセス トークンの `scope`（空白区切り）を、範囲の並びにする（#589）</summary>
        /// <param name="scope">`scope` のクレームの値（文字列。無ければ null）</param>
        /// <returns>範囲の並び（無ければ空）</returns>
        /// <remarks>
        /// - **範囲は RFC 9068 §2.2.3 の `scope`（空白区切りの文字列）だけで読む**（#589）。**独自の `scopes`（配列）は読まない**
        /// - **配備の前に出したトークン（`scopes` しか無い）は考えない**（人の判断。寿命が尽きるまで、範囲が空として扱われる）
        /// - **区切りは空白（%x20）だけ**（RFC 6749 §3.3）。空の要素は捨てる
        /// </remarks>
        public static List<string> ScopesOf(string scope)
        {
            if (string.IsNullOrEmpty(scope))
            {
                return new List<string>();
            }

            return scope.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        }

        /// <summary>アクセス トークンの payload の `scope` を、範囲の並びにする（#589）</summary>
        /// <param name="payload">アクセス トークンの payload</param>
        /// <returns>範囲の並び（無い・文字列でなければ空）</returns>
        public static List<string> ScopesOf(JObject payload)
        {
            JToken scope = payload?[OAuth2AndOIDCConst.scope];
            return CmnAccessToken.ScopesOf(
                scope != null && scope.Type == JTokenType.String ? (string)scope : null);
        }

        #endregion

        #region ToNumericDate

        /// <summary>時刻の文字列を NumericDate（Unix 秒）にする（#294）</summary>
        /// <param name="value">W3C（ISO 8601）形式、または Unix 秒の文字列</param>
        /// <returns>Unix 秒（空・読めなければ null）</returns>
        /// <remarks>
        /// **`auth_time` は JSON の数値**（OIDC Core §2。RFC 7519 の NumericDate）。
        /// **以前は W3C 形式の文字列のまま載せていた**（`AccountController.AddAuthTimeClaim` が W3C で渡す）。
        /// **既に数値なら、そのまま**（refresh_token の payload から作り直す経路）。
        /// </remarks>
        private static long? ToNumericDate(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return null;
            }

            long seconds;
            if (long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out seconds))
            {
                return seconds;
            }

            DateTimeOffset time;
            if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out time))
            {
                return time.ToUnixTimeSeconds();
            }

            return null;
        }

        #endregion

        #region AddClaims

        /// <summary>AddClaims</summary>
        /// <param name="tokenClaimSet">Dictionary(string, object)</param>
        /// <param name="identity">ClaimsIdentity</param>
        private static void AddClaims(Dictionary<string, object> tokenClaimSet, ClaimsIdentity identity)
        {
            // 予約Claimを追加
            identity.AddClaim(new Claim(ClaimTypes.Name, (string)tokenClaimSet[OAuth2AndOIDCConst.sub]));
            // exp/nbf/iatは数値。Claimの値はstringなのでToStringで変換する。
            identity.AddClaim(new Claim(OAuth2AndOIDCConst.UrnExpirationTimeClaim, tokenClaimSet[OAuth2AndOIDCConst.exp].ToString()));
            identity.AddClaim(new Claim(OAuth2AndOIDCConst.UrnNotBeforeClaim, tokenClaimSet[OAuth2AndOIDCConst.nbf].ToString()));
            identity.AddClaim(new Claim(OAuth2AndOIDCConst.UrnIssuedAtClaim, tokenClaimSet[OAuth2AndOIDCConst.iat].ToString()));
            identity.AddClaim(new Claim(OAuth2AndOIDCConst.UrnJwtIdClaim, (string)tokenClaimSet[OAuth2AndOIDCConst.jti]));

            // 基本Claimを追加
            // scope（RFC 9068 §2.2.3。**独自の `scopes` は読まない**。#589）
            List<string> scopes = CmnAccessToken.ScopesOf(
                tokenClaimSet.TryGetValue(OAuth2AndOIDCConst.scope, out object scope) ? scope as string : null);
            // nonceは、認可リクエストで指定されなかった場合、Tokenに含まれない（#191）。
            tokenClaimSet.TryGetValue(OAuth2AndOIDCConst.nonce, out object nonce);

            Helper.AddClaim(identity,
                (string)tokenClaimSet[OAuth2AndOIDCConst.aud], scopes, null, (string)nonce);

            // - sid（#310 の段階 1）
            //   **refresh_token で作り直すときに、同じ sid を引き継ぐ**ため。
            //   **ここで戻さないと、作り直した id_token から sid が消える**
            //   （**RP から見ると、同じセッションが別物に見える**）。
            if (tokenClaimSet.TryGetValue(OAuth2AndOIDCConst.sid, out object sid))
            {
                if (!string.IsNullOrEmpty((string)sid))
                {
                    identity.AddClaim(new Claim(Const.UrnSidClaim, (string)sid));
                }
            }

            // 拡張Claimを追加
            // - cnf
            if (tokenClaimSet.ContainsKey(OAuth2AndOIDCConst.cnf))
            {
                JObject cnf = (JObject)tokenClaimSet[OAuth2AndOIDCConst.cnf];

                if(cnf.ContainsKey(OAuth2AndOIDCConst.x5t + CmnAccessToken.S256))
                    identity.AddClaim(new Claim(OAuth2AndOIDCConst.UrnCnfX5tClaim + CmnAccessToken.S256,
                        (string)cnf[OAuth2AndOIDCConst.x5t + CmnAccessToken.S256]));
                else if(cnf.ContainsKey(OAuth2AndOIDCConst.x5t + CmnAccessToken.S512))
                    identity.AddClaim(new Claim(OAuth2AndOIDCConst.UrnCnfX5tClaim + CmnAccessToken.S512,
                        (string)cnf[OAuth2AndOIDCConst.x5t + CmnAccessToken.S512]));

                //  **DPoP の縛り**（#311 の段階 2）。
                //    **mTLS と排他ではない**（両方書かれていることが在る）ので、
                //    **`else if` で繋がない。**
                if (cnf.ContainsKey(OAuth2AndOIDCConst.jkt))
                    identity.AddClaim(new Claim(Const.UrnCnfJktClaim, (string)cnf[OAuth2AndOIDCConst.jkt]));
            }
            
            //// - fapi
            //if (tokenClaimSet.ContainsKey(OAuth2AndOIDCConst.fapi))
            //{
            //    identity.AddClaim(new Claim(OAuth2AndOIDCConst.Claim_FApi, (string)tokenClaimSet[OAuth2AndOIDCConst.fapi]));
            //}
        }

        #endregion

        #endregion
    }
}
