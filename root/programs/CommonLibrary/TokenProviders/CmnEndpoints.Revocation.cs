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
//* クラス日本語名  ：CmnEndpoints（ライブラリ）の 取り消し・照会エンドポイント
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/29  玄人 幸道         新規（CmnEndpoints.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         照会の cnf に jkt を入れる。using を整理した（#294）
//*  2026/10/30  玄人 幸道         照会で、消された利用者・SecurityStamp が変わった利用者の refresh_token を active=false にする（#294）
//*  2026/11/01  玄人 幸道         RevocationProvider を TokenProviders へ移したので、using を整理した（#321）
//*  2026/11/01  玄人 幸道         失効の記録に access_token の exp を渡す（#322）
//*  2026/12/05  玄人 幸道         照会の exp・iat・nbf を JSON の数値で返す（RFC 7662 §2.2。#473）
//*  2026/12/16  玄人 幸道         照会の token_type を、DPoP の鍵に縛ったアクセス トークンでは DPoP にする（RFC 9449 §6.2。#542）
//*  2026/12/17  玄人 幸道         refresh_token の照会に、絶対の期限を exp で返す（RFC 7662 §2.2。#556）
//*  2026/12/19  玄人 幸道         照会の応答に scope・client_id を返すようにした（RFC 7662 §2.2。#584）
//*  2026/12/20  玄人 幸道         照会の応答に写すクレームを、RFC 7662 §2.2 の名前の一覧に限った（nonce を返していた。#590）
//*  2026/12/20  玄人 幸道         照会の応答から独自の scopes を消した（#589）
//*  2026/12/29  玄人 幸道         refresh_token の照会でも、範囲を今の登録の範囲で絞り、空になれば active=false にした（#627）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

using System;
using System.Globalization;
using System.Linq;
using System.Collections.Generic;
using System.Security.Claims;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>CmnEndpoints（取り消し・照会エンドポイント）</summary>
    public partial class CmnEndpoints
    {
        #region Revocation / Introspection Endpoint

        #region Public

        #region RevokeToken / IntrospectToken

        /// <summary>トークンを失効させる（RFC 7009）。クライアント認証は済んでいること。</summary>
        /// <param name="client_id">認証済みのclient_id</param>
        /// <param name="token">失効させるトークン</param>
        /// <param name="token_type_hint">token_type_hint（任意）</param>
        /// <returns>成功なら空の辞書。他クライアントのトークンなら error を持つ辞書</returns>
        /// <remarks>
        /// 両アプリの /revoke から呼ぶ（#200 で Controller から移した）。
        /// ・無効なトークン（存在しない・失効済み・期限切れ）も成功として扱う（RFC 7009 2.2）（#200）
        /// ・他のクライアントのトークンは、要求を拒否してエラーを返す（RFC 7009 2.1）（#194）
        /// </remarks>
        public static Dictionary<string, string> RevokeToken(
            string client_id, string token, string token_type_hint)
        {
            Dictionary<string, string> err = new Dictionary<string, string>();

            foreach (string type in CmnEndpoints.TokenSearchOrder(token_type_hint))
            {
                if (type == OAuth2AndOIDCConst.AccessToken)
                {
                    // 検証（署名・期限・失効済みか）に通らなければ、access_token としては見つからない。
                    if (!CmnAccessToken.VerifyAccessToken(token, out ClaimsIdentity identity))
                    {
                        continue;
                    }

                    // Tokenが呼び出し元に発行されたものかを確認（RFC 7009 2.1）（#194）
                    if (!CmnEndpoints.CheckTokenOwner(client_id, identity))
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "The token was not issued to this client.");
                        return err;
                    }

                    // access_token取消（jtiで記録する）
                    Claim jti = identity.Claims.Where(
                        x => x.Type == OAuth2AndOIDCConst.UrnJwtIdClaim).FirstOrDefault<Claim>();

                    if (jti != null)
                    {
                        // **exp も記録する**（#322。exp を過ぎた記録を消す基準）。読めなければ null ＝ 消さない。
                        Claim exp = identity.Claims.Where(
                            x => x.Type == OAuth2AndOIDCConst.UrnExpirationTimeClaim).FirstOrDefault<Claim>();

                        RevocationProvider.Create(jti.Value,
                            (exp != null && long.TryParse(exp.Value, out long expValue)) ? expValue : (long?)null);
                    }

                    return err; // 成功（空）
                }
                else
                {
                    string tokenPayload = RefreshTokenProvider.Refer(token);

                    if (string.IsNullOrEmpty(tokenPayload))
                    {
                        continue;
                    }

                    // Tokenが呼び出し元に発行されたものかを確認（RFC 7009 2.1）（#194）
                    if (!CmnEndpoints.CheckRefreshTokenOwner(client_id, tokenPayload))
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "The token was not issued to this client.");
                        return err;
                    }

                    // refresh_token取消
                    RefreshTokenProvider.Delete(token);
                    return err; // 成功（空）
                }
            }

            // どの種類でも見つからない ＝ 無効なトークン。
            // 使えなくするという目的は達しているので、エラーにしない（RFC 7009 2.2）（#200）。
            return err;
        }

        /// <summary>トークンのメタデータを返す（RFC 7662）。クライアント認証は済んでいること。</summary>
        /// <param name="client_id">認証済みのclient_id</param>
        /// <param name="token">問い合わせるトークン</param>
        /// <param name="token_type_hint">token_type_hint（任意）</param>
        /// <returns>active と、有効ならメタデータ</returns>
        /// <remarks>
        /// 両アプリの /introspect から呼ぶ（#200 で Controller から移した）。
        /// ・無効なトークン（存在しない・失効済み・期限切れ）は active=false（RFC 7662 2.2）（#200）
        /// ・他のクライアントのトークンも active=false だけを返す（RFC 7662 2.2 / 4）（#194）
        /// </remarks>
        public static Dictionary<string, object> IntrospectToken(
            string client_id, string token, string token_type_hint)
        {
            Dictionary<string, object> ret = new Dictionary<string, object>();

            foreach (string type in CmnEndpoints.TokenSearchOrder(token_type_hint))
            {
                string accessToken = token;

                //  **refresh_token の絶対の期限**（一族の最初の発行 ＋ 期限。入れ替えても変わらない。#556）
                DateTimeOffset? refreshExpiresAt = null;

                if (type == OAuth2AndOIDCConst.RefreshToken)
                {
                    string tokenPayload = RefreshTokenProvider.Refer(token, out refreshExpiresAt);

                    if (string.IsNullOrEmpty(tokenPayload))
                    {
                        continue;
                    }

                    //  **更新で断られるものは、active=false にする**（#294。`GrantRefreshTokenCredentials` と同じ確認）。
                    //    **SecurityStamp のハッシュも、ここで外れる**（メタデータに出さない）。
                    if (!CmnEndpoints.CheckUserOfRefreshToken(client_id, ref tokenPayload))
                    {
                        continue;
                    }

                    //  **範囲も、更新と同じく今の登録の範囲で絞る**（#627）。**絞った結果が空なら、更新で断られるので active=false。**
                    //    **呼び出し元の登録で絞る** — **呼び出し元に出したものでなければ、下の `CheckTokenOwner` が断る。**
                    if (!CmnEndpoints.NarrowScopeOfRefreshToken(client_id, tokenPayload, out tokenPayload))
                    {
                        continue;
                    }

                    // AccessToken化して、検証とメタデータの取り出しを共通化する。
                    // 有効期限を「現在時刻」にすると、作ってから検証するまでの間に秒をまたいだとき
                    // 失効扱いになる（VerifyExp は秒単位の exp >= now）。検証の間は持つ期限にする（#200）。
                    accessToken = CmnAccessToken.ProtectFromPayload(
                        "", tokenPayload, DateTimeOffset.Now.Add(Config.OAuth2AccessTokenExpireTimeSpanFromMinutes),
                        null, OAuth2AndOIDCEnum.ClientMode.normal, out string aud, out string sub);
                }

                if (string.IsNullOrEmpty(accessToken)
                    || !CmnAccessToken.VerifyAccessToken(accessToken, out ClaimsIdentity identity))
                {
                    continue;
                }

                // Tokenが呼び出し元に発行されたものでなければ、
                // メタデータを返さない（RFC 7662 2.2 / 4）（#194）。
                if (!CmnEndpoints.CheckTokenOwner(client_id, identity))
                {
                    ret.Add(OAuth2AndOIDCConst.active, false);
                    return ret;
                }

                // メタデータの返却
                ret.Add(OAuth2AndOIDCConst.active, true);

                // **token_type は「トークンの型」**（RFC 6749 5.1 の bearer など）であって、
                //   見つかった種別（access_token / refresh_token）ではない（#218）。
                //   トークン応答（CreateAccessTokenResponse）と同じ値を返す。
                //   **リフレッシュ トークンには 5.1 の型が無いので、付けない**
                //   （RFC 7662 2.2 では OPTIONAL）。
                //   **DPoP の鍵に縛ったアクセス トークンは `DPoP`**（RFC 9449 §6.2 の MUST）。
                //   **以前は縛りの有無を見ずに `bearer` を返していた**（#542）。
                //   縛りの印（`Const.UrnCnfJktClaim`）は、トークン応答で `DPoP` を返したときだけ入る。
                //   **mTLS だけで縛ったトークンは `bearer` のまま**（RFC 8705 は token_type を変えない）。
                if (type == OAuth2AndOIDCConst.AccessToken)
                {
                    bool dpopBound = identity.Claims.Any(c => c.Type == Const.UrnCnfJktClaim);

                    ret.Add(OAuth2AndOIDCConst.token_type,
                        dpopBound ? OAuth2AndOIDCConst.DPoP : OAuth2AndOIDCConst.Bearer.ToLower());
                }

                //  **refresh_token の `exp` は、絶対の期限**（RFC 7662 §2.2 の整数の時刻。#556）。
                //    下の一時的な access_token の `exp` は返さない（#200）。**最初の発行の時刻を持たない値（#556 の前に出したもの）には付けない。**
                if (type == OAuth2AndOIDCConst.RefreshToken && refreshExpiresAt.HasValue)
                {
                    ret.Add(OAuth2AndOIDCConst.exp, refreshExpiresAt.Value.ToUnixTimeSeconds());
                }

                string scope = "";

                //  **`cnf` は 1 つのオブジェクトにまとめる**（RFC 7800 §3.1 / RFC 8705 §3.2 / RFC 9449 §6.2）。
                //    **mTLS（`x5t#S256`）と DPoP（`jkt`）は両方在ることが在る**（#311 の段階 2）。
                //    **以前は `jkt` を返していなかった**（#294）。
                Dictionary<string, string> cnf = new Dictionary<string, string>();

                foreach (Claim claim in identity.Claims)
                {
                    //  **DPoP の縛りは、`urn:oauth:` の外の名前で持っている**（`Const.UrnCnfJktClaim`）ので、
                    //    **下の絞り込みより前に拾う。**
                    if (claim.Type == Const.UrnCnfJktClaim)
                    {
                        cnf[OAuth2AndOIDCConst.jkt] = claim.Value;
                        continue;
                    }

                    if (!claim.Type.StartsWith(OAuth2AndOIDCConst.UrnClaimBase))
                    {
                        continue;
                    }

                    if (claim.Type == OAuth2AndOIDCConst.UrnScopesClaim)
                    {
                        scope += claim.Value + " ";
                    }
                    else if (claim.Type.StartsWith(OAuth2AndOIDCConst.UrnCnfX5tClaim))
                    {
                        cnf[OAuth2AndOIDCConst.x5t
                            + claim.Type.Substring(OAuth2AndOIDCConst.UrnCnfX5tClaim.Length)] = claim.Value;
                    }
                    else
                    {
                        string name = claim.Type.Substring(OAuth2AndOIDCConst.UrnClaimBase.Length);

                        //  **写すのは、RFC 7662 §2.2 の名前だけ**（`IntrospectionClaimNames`。完全な一致）。
                        //    **以前は `urn:oauth:claim:` のクレームを全部写していた**ので、検証のために積んだ `nonce`（OIDC の認可要求の値）まで返していた（#590）。
                        //    **RFC 7662 §2.2 は独自の項目を認める（MAY）ので、RFC の違反ではない**が、`nonce` は OIDC の認可要求・ID トークンに結び付く値で、照会の応答の項目ではない（設計の決定）。
                        //    **後からトークンに積むクレームを増やしても、ここに足さない限り応答には出ない。**
                        if (!CmnEndpoints.IntrospectionClaimNames.Contains(name))
                        {
                            continue;
                        }

                        // refresh_token の exp / nbf / iat / jti は、上で作った一時的な access_token の値で、
                        // refresh_token 自身のものではない。誤解を招くので返さない（#200）。
                        if (type == OAuth2AndOIDCConst.RefreshToken
                            && (name == OAuth2AndOIDCConst.exp || name == OAuth2AndOIDCConst.nbf
                                || name == OAuth2AndOIDCConst.iat || name == OAuth2AndOIDCConst.jti))
                        {
                            continue;
                        }

                        //  **exp・iat・nbf は整数の時刻**（RFC 7662 §2.2「Integer timestamp」）。
                        //    **クレームの値は文字列なので、そのまま写すと JSON の文字列になっていた**（#473）。
                        if ((name == OAuth2AndOIDCConst.exp || name == OAuth2AndOIDCConst.nbf || name == OAuth2AndOIDCConst.iat)
                            && long.TryParse(claim.Value, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds))
                        {
                            ret.Add(name, seconds);
                        }
                        else
                        {
                            ret.Add(name, claim.Value);
                        }
                    }
                }

                if (cnf.Count > 0)
                {
                    ret.Add(OAuth2AndOIDCConst.cnf, cnf);
                }

                //  **`scope`・`client_id`**（RFC 7662 §2.2 の OPTIONAL。#584）。
                //    **以前は範囲を独自の `scopes` だけで返し、`client_id` を返していなかった**ので、RFC 7662 に沿った資源サーバは範囲もクライアントも読めなかった。
                //    **範囲は `scope` だけで返す**（#589 で独自の `scopes` を消した）。**`client_id` は `aud`**（#288。トークンを出したクライアント）。
                if (!string.IsNullOrEmpty(scope.Trim()))
                {
                    ret.Add(OAuth2AndOIDCConst.scope, scope.Trim());
                }

                string clientIdOfToken = identity.Claims
                    .FirstOrDefault(c => c.Type == OAuth2AndOIDCConst.UrnAudienceClaim)?.Value;
                if (!string.IsNullOrEmpty(clientIdOfToken))
                {
                    ret.Add(OAuth2AndOIDCConst.client_id, clientIdOfToken);
                }

                return ret; // 成功
            }

            // どの種類でも見つからない ＝ 使えないトークン。
            // エラーではなく、問い合わせへの正常な答えとして active=false を返す（RFC 7662 2.2）（#200）。
            ret.Add(OAuth2AndOIDCConst.active, false);
            return ret;
        }

        #endregion

        #endregion

        #region Private

        #region 照会の応答に写すクレーム

        /// <summary>照会の応答に写す、トークンのクレームの名前（RFC 7662 §2.2。#590）</summary>
        /// <remarks>
        /// **`urn:oauth:claim:` のクレームのうち、この名前だけを写す**（完全な一致。`StringComparer.Ordinal`）。
        /// **`active`・`token_type`・`scope`・`client_id`・`cnf` は、`IntrospectToken` が個別に作る**ので、ここには入れない。
        /// **`sub`（RFC 7662 §2.2 の OPTIONAL）は、クレームではなく `ClaimsIdentity.Name` に在るので、今は返していない**（#590 では変えていない）。
        /// **以前は全部を写していた**ので、検証のために積んだ `nonce` を返していた。
        /// **一覧に限るのは設計の決定である**（RFC 7662 §2.2 は、独自の項目を認める段落で独自の項目を認める（MAY）ので、`nonce` を返すことは RFC の違反ではない。
        /// **`nonce` は OIDC の認可要求・ID トークンに結び付く値で、照会の応答の項目ではない**。**トークンに積む名前が増えても、ここに足さない限り応答に出ない**）。
        /// **使えないトークン（`active=false`）には、`active` のほかに何も返さない**（RFC 7662 §2.2・§4。`IntrospectToken`）。
        /// </remarks>
        private static readonly HashSet<string> IntrospectionClaimNames = new HashSet<string>(StringComparer.Ordinal)
        {
            OAuth2AndOIDCConst.iss,
            OAuth2AndOIDCConst.aud,
            OAuth2AndOIDCConst.exp,
            OAuth2AndOIDCConst.nbf,
            OAuth2AndOIDCConst.iat,
            OAuth2AndOIDCConst.jti
        };

        #endregion

        #region Token所有者の確認

        /// <summary>Tokenが、認証したクライアントに発行されたものかを確認する</summary>
        /// <param name="client_id">認証済みのclient_id</param>
        /// <param name="identity">ClaimsIdentity（VerifyAccessTokenの結果）</param>
        /// <returns>bool</returns>
        /// <remarks>RFC 7009 2.1 / RFC 7662 2.1（#194）</remarks>
        private static bool CheckTokenOwner(string client_id, ClaimsIdentity identity)
        {
            if (string.IsNullOrEmpty(client_id) || identity == null) return false;

            Claim aud = identity.Claims.Where(
                x => x.Type == OAuth2AndOIDCConst.UrnAudienceClaim).FirstOrDefault<Claim>();

            return (aud != null && aud.Value == client_id);
        }

        /// <summary>RefreshTokenが、認証したクライアントに発行されたものかを確認する</summary>
        /// <param name="client_id">認証済みのclient_id</param>
        /// <param name="tokenPayload">RefreshTokenProvider.Referの結果</param>
        /// <returns>bool</returns>
        /// <remarks>RFC 7009 2.1（#194）</remarks>
        private static bool CheckRefreshTokenOwner(string client_id, string tokenPayload)
        {
            if (string.IsNullOrEmpty(client_id) || string.IsNullOrEmpty(tokenPayload)) return false;

            JObject payload = (JObject)JsonConvert.DeserializeObject(tokenPayload);

            return (payload != null
                && (string)payload[OAuth2AndOIDCConst.aud] == client_id);
        }

        #endregion

        #region TokenSearchOrder

        /// <summary>
        /// token_type_hint から、トークンを探す順番を決める。
        /// </summary>
        /// <param name="token_type_hint">token_type_hint（省略・未知の値は既定の順番）</param>
        /// <returns>探す順番（access_token / refresh_token）</returns>
        /// <remarks>
        /// ヒントは探す順番の手掛かりにすぎない。
        /// ヒントの種類で見つからなければ、他の種類も探す（RFC 7009 2.1 / RFC 7662 2.1）（#200）。
        /// </remarks>
        private static string[] TokenSearchOrder(string token_type_hint)
        {
            if (token_type_hint == OAuth2AndOIDCConst.RefreshToken)
            {
                return new string[] { OAuth2AndOIDCConst.RefreshToken, OAuth2AndOIDCConst.AccessToken };
            }

            return new string[] { OAuth2AndOIDCConst.AccessToken, OAuth2AndOIDCConst.RefreshToken };
        }

        #endregion

        #endregion

        #endregion
    }
}