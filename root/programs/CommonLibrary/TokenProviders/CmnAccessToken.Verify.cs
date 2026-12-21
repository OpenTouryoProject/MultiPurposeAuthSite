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
//* クラス日本語名  ：CmnAccessToken の 検証
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/31  玄人 幸道         新規（CmnAccessToken.cs から partial に分割。#294）
//*  2026/10/31  玄人 幸道         pairwise でも利用者が居なければ受けない（C-57）。nbf を確かめる（#294）
//*  2026/11/01  玄人 幸道         RevocationProvider を TokenProviders へ移したので、using を整理した（#321）
//*  2026/11/06  玄人 幸道         exp を、カルチャに依らない文字列で渡す。無ければ例外にせず検証の失敗にする（#336）
//*  2026/11/06  玄人 幸道         exp・nbf を Open棟梁 の VerifyExpClaim・VerifyNbfClaim で確かめる。読めない nbf は断る（#337）
//*  2026/11/23  玄人 幸道         認可の ID がまとめて失効していれば受けない（認可コードの再利用。#421）
//*  2026/12/15  玄人 幸道         利用者の関わらないトークンの印があれば、利用者を引かずにクライアント アカウントとして受け、IsClientToken・UserOf を足した（RFC 9700 §4.15.1。#544）
//*  2026/12/22  玄人 幸道         資源サーバの ACCESS ログに出す利用者の名前を引く UserNameForAccessLog を足した（#613）
//**********************************************************************************

#if NETFX
using MultiPurposeAuthSite.Entity;
#else
using MultiPurposeAuthSite;
#endif
using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Security.Claims;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;
using Touryo.Infrastructure.Public.Security.Jwt;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>CmnAccessToken（検証）</summary>
    public partial class CmnAccessToken
    {
        #region Verify

        /// <summary>JWT の署名だけを検証する（#232）</summary>
        /// <param name="jwt">JWS（コンパクト形式）</param>
        /// <returns>この認可サーバの鍵で署名されていれば true</returns>
        /// <remarks>
        /// **id_token_hint の検証に使う**（RP-Initiated Logout 1.0 §2）。
        /// そちらは **exp が切れていても受ける**（SHOULD）ため、
        /// 期限・失効まで見る VerifyAccessToken は使えない。
        /// **iss や aud の確認は、呼び出し側が行う。**
        /// </remarks>
        public static bool VerifySignature(string jwt)
        {
            if (string.IsNullOrEmpty(jwt))
            {
                return false;
            }

            JWS jws = CmnAccessToken.SelectJws(jwt);

            //  **こちらは `id_token` なので `JWT` を期待する**（#302 の段階 2）。
            //    **`id_token_hint` に access_token を渡されても、ここで落ちる。**
            return jws != null && jws.Verify(jwt, JwtConst.JWT);
        }

        /// <summary>access_token を検証する（claims を返さない版）</summary>
        /// <param name="jwt">string</param>
        /// <param name="identity">ClaimsIdentity</param>
        /// <returns>検証結果</returns>
        public static bool VerifyAccessToken(string jwt, out ClaimsIdentity identity)
        {
            JObject claims = null;
            return CmnAccessToken.VerifyAccessToken(jwt, out claims, out identity);
        }

        /// <summary>access_token を検証する</summary>
        /// <param name="jwt">string</param>
        /// <param name="claims">out JObject</param>
        /// <param name="identity">out ClaimsIdentity</param>
        /// <returns>検証結果</returns>
        /// <remarks>
        /// | 確かめること | |
        /// |---|---|
        /// | 署名と `typ`（`at+jwt`） | `SelectJws` の鍵で |
        /// | 失効 | `RevocationProvider`（`jti`） |
        /// | `iss`・クライアントの登録・`exp`・`nbf` | `nbf` は時刻のずれを `NbfLeewaySeconds` まで許す（#294） |
        /// | **`sub` の持ち主** | **利用者が居れば受ける。居なければ、クライアント アカウントとして `sub` を照合する** |
        ///
        /// **pairwise でも同じ判定にする**（C-57。#294）。
        /// **以前は pairwise なら利用者を確かめずに受けていた**ので、
        /// **利用者を消しても、その人の access_token が期限まで通った**（public は落ちていた）。
        /// </remarks>
        public static bool VerifyAccessToken(string jwt, out JObject claims, out ClaimsIdentity identity)
        {
            claims = null; // = new JObject();
            // JObjectのnull対策は内包するCollectionの型自体が変わるので上手く行かない。
            // ≒ OAuth2EndpointController.GetUserClaimsでのnullチェックは必要。

            identity = new ClaimsIdentity();

            if (!string.IsNullOrEmpty(jwt))
            {
                // 検証（鍵の選択は SelectJws に切り出した。#232）
                JWS jws = CmnAccessToken.SelectJws(jwt);

                //  **`typ` は `at+jwt` を期待する**（#302 の段階 2。RFC 9068 §4）。
                //    **リソース サーバは、access_token 以外の JWT を受け取ったら拒否する。**
                //    **id_token や Request Object が流れ込んでも、ここで落ちる。**
                //    **Open棟梁 の既定（引数なしの `Verify`）は照合しない**ので、
                //    **期待値は呼ぶ側が決める**（Open棟梁 #611 の決め事）。
                // jwsが決まらなかった場合（kid無し、ヘッダ破損など）は検証失敗（#185）。
                if (jws != null && jws.Verify(jwt, JwtConst.AT_JWT))
                {
                    // 検証できた。

                    // デシリアライズ、
                    string[] temp = jwt.Split('.');
                    string json = CustomEncode.ByteToString(CustomEncode.FromBase64UrlString(temp[1]), CustomEncode.UTF_8);
                    Dictionary<string, object> tokenClaimSet = JsonConvert.DeserializeObject<Dictionary<string, object>>(json);

                    DateTime? datetime = RevocationProvider.Get((string)tokenClaimSet[OAuth2AndOIDCConst.jti]);

                    //  **認可の ID がまとめて失効していないか**（#421）。
                    //    **認可コードが再利用されたら、そのコードから出したトークン（更新で出したものも含む）を失効させる**（RFC 6749 §4.1.2）。
                    //    **認可の ID を持たないトークン**（認可コードを通らない経路・この変更の前に出したもの）**は、jti だけを見る。**
                    bool authorizationRevoked =
                        tokenClaimSet.TryGetValue(Const.AuthorizationIdClaim, out object authorizationId)
                        && RevocationProvider.IsAuthorizationRevoked(authorizationId as string);

                    if (datetime == null && !authorizationRevoked)
                    {
                        // iss, expの検証
                        //  **クライアントの登録が、まだ在ること**（#307 の段階 2）。
                        //    **撤去されたクライアントのトークンを、期限まで通してはならない**
                        //    （RFC 7592 §2.3 : 削除したら、そのクライアントのトークンを無効にすべき）。
                        //
                        //  **以前は `GetClientSecret(aud) != null` だったが、効いていなかった** —
                        //    **`GetClientSecret` は、未登録でも `""` を返す**ので、**常に真**だった。
                        //    **`IsNullOrEmpty` にもしない** — **秘密を持たない public クライアントが止まる。**
                        if ((string)tokenClaimSet[OAuth2AndOIDCConst.iss] == CmnServerParams.IssuerId
                            && Helper.GetInstance().HasClient((string)tokenClaimSet[OAuth2AndOIDCConst.aud])
                            //  **exp は、Open棟梁 の `VerifyExpClaim` で確かめる**（OpenTouryo#661。#337）。
                            //    以前は文字列に直して `VerifyExp` に渡していた（#336 でカルチャに依らない形にした）。
                            //    **数値の文字列も読む**ので、文字列で発行された過去のトークンも、そのまま通る。
                            //  **無ければ、例外にせず検証の失敗にする**（#336。以前はインデクサが KeyNotFoundException を投げた）。
                            && tokenClaimSet.TryGetValue(OAuth2AndOIDCConst.exp, out object exp)
                            && CmnJwtToken.VerifyExpClaim(
                                CmnAccessToken.ToClaimToken(exp), DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                            //  **nbf も確かめる**（RFC 7519 §4.1.5。#294）
                            && CmnAccessToken.VerifyNbf(tokenClaimSet))
                        {
                            // claims
                            if(tokenClaimSet.ContainsKey(OAuth2AndOIDCConst.claims))
                                claims = (JObject)tokenClaimSet[OAuth2AndOIDCConst.claims];

                            //  **利用者の関わらないトークン（client_credentials・JWT Bearer）か**（#544）。
                            //    **印があれば、利用者を引かない**（下のクライアント アカウントの照合だけ）。
                            //    **以前は sub をまず利用者として引いた**ので、クライアントの識別の名前（所有者の利用者名）を
                            //    **ほかの利用者の `Users.Id` と同じ文字列にすると、その利用者のトークンとして通った**（RFC 9700 §4.15.1）。
                            //    **印の無いトークン**（この変更の前に出したもの）は、期限まで従来どおり利用者から引く。
                            bool clientToken = tokenClaimSet.TryGetValue(Const.ClientTokenClaim, out object marker)
                                && marker is bool b && b;

                            // subの検証
                            // ApplicationUser を取得する（pairwise なら PPID から引く）。
                            ApplicationUser user = clientToken ? null : PPIDExtension.GetUserFromSub(
                                (string)tokenClaimSet[OAuth2AndOIDCConst.aud],
                                (string)tokenClaimSet[OAuth2AndOIDCConst.sub]);

                            // **pairwise でも、利用者が居ることを確かめる**（C-57。#294）。
                            //   以前は pairwise なら、ここで無条件に受けていた。
                            //   **pairwise のクライアントの client_credentials は、sub がクライアント名**なので、
                            //   **下のクライアント アカウントの照合で通る。**
                            if (user != null)
                            {
                                // User Accountの場合
                                CmnAccessToken.AddClaims(tokenClaimSet, identity);
                                return true;
                            }
                            else
                            {
                                // Client Accountの場合

                                // ClaimとStoreのAudience(aud)に対応するSubject(sub)が一致するかを確認し、一致する場合のみ、認証する。
                                // ※ でないと、UserStoreから削除されたUser Accountが、Client Accountに化けることになる。
                                if ((string)tokenClaimSet[OAuth2AndOIDCConst.sub]
                                    == Helper.GetInstance().GetClientName((string)tokenClaimSet[OAuth2AndOIDCConst.aud]))
                                {
                                    CmnAccessToken.AddClaims(tokenClaimSet, identity);
                                    //  **資源の側が利用者を引かないように、印を移す**（`IsClientToken`。#544）。
                                    identity.AddClaim(new Claim(Const.ClientTokenClaim, "true"));
                                    return true;
                                }
                            }
                        }
                        else
                        {
                            // クレーム検証の失敗
                        }
                    }
                    else
                    {
                        // 取り消し済み
                    }
                }
                else
                {
                    // JWT署名検証の失敗
                }
            }
            else
            {
                // 引数に問題
            }

            return false;
        }

        /// <summary>利用者の関わらないトークン（client_credentials・JWT Bearer）か（#544）</summary>
        /// <param name="identity">`VerifyAccessToken` が返した ClaimsIdentity</param>
        /// <returns>クライアントのトークンなら true</returns>
        /// <remarks>
        /// **`VerifyAccessToken` が、クライアント アカウントとして受けたトークンに印を付ける**
        /// （印の無い、この変更の前に出したトークンも、利用者が居なくクライアントの名前と一致すれば付く）。
        /// </remarks>
        public static bool IsClientToken(ClaimsIdentity identity)
        {
            return identity != null && identity.HasClaim(c => c.Type == Const.ClientTokenClaim);
        }

        /// <summary>トークンの利用者を引く（クライアントのトークンなら null。#544）</summary>
        /// <param name="identity">`VerifyAccessToken` が返した ClaimsIdentity</param>
        /// <param name="clientId">トークンの aud（client_id）</param>
        /// <returns>ApplicationUser（居ない・クライアントのトークンなら null）</returns>
        /// <remarks>
        /// **資源の側でトークンから利用者を引くときは、ここを通す**（`/userinfo`・CIBA・Push・動的登録の管理の口）。
        /// **クライアントのトークンの sub は、ほかの利用者の `Users.Id` と同じ文字列になりうる**（RFC 9700 §4.15.1）。
        /// </remarks>
        public static ApplicationUser UserOf(ClaimsIdentity identity, string clientId)
        {
            return identity == null || string.IsNullOrEmpty(clientId) || CmnAccessToken.IsClientToken(identity)
                ? null : PPIDExtension.GetUserFromSub(clientId, identity.Name);
        }

        /// <summary>資源サーバの ACCESS ログに出す、トークンの利用者の名前（#613）</summary>
        /// <param name="authorization">要求の Authorization ヘッダの値（Bearer・DPoP）</param>
        /// <returns>利用者の名前（利用者のトークンで、利用者を引けたときだけ。ほかは null）</returns>
        /// <remarks>
        /// **ログのためだけに使う。** 資源サーバの口の判定（縛りを含む）は、口の中の `VerifyAccessToken`・`VerifyCertificateBinding`・
        /// DPoP の確かめと `UserOf` で行う（この結果を口は読まない）。
        ///
        /// | 確かめること | |
        /// |---|---|
        /// | トークン | `VerifyAccessToken`（署名・`typ`・失効・`iss`・`exp`・`nbf`・`sub` の持ち主） |
        /// | 利用者 | `UserOf`（**クライアントだけのトークンは null**。RFC 9700 §4.15.1。#544） |
        /// | 縛り（mTLS・DPoP） | **確かめない**（DPoP の証明を確かめると、口の中の確かめの前に `jti` を使い切るため） |
        ///
        /// **Open棟梁 の基盤の Bearer の確かめ（`MyBaseAsyncApiController`）は使わない。** 基盤は期待する `aud` を
        /// `OAuth2AndOidcClientID`（MPAS では ID 連携で上流に登録した MPAS の client_id）から読むので、
        /// MPAS が RP に出すトークンは通らず、ログの利用者の名前はいつも「未認証」だった（#612・#613）。
        ///
        /// **縛りを確かめない**ので、**縛りで断られた要求の行にも、トークンの利用者の名前が出る**（ログの名前は「確かめに通った」の意味ではない）。
        ///
        /// **口の中でも同じ確かめをするので、資源サーバの要求ごとに、署名の検証・失効の照会・利用者の引きが 2 回になる。**
        /// 口の中の結果を持ち回る形にはしていない（口ごとに確かめ方が違い、ログの属性が先に動く）。重くなるなら、ここを見直す。
        ///
        /// **例外にしない**（読めない値・DB の失敗は null。ログのために要求を止めない）。
        /// </remarks>
        public static string UserNameForAccessLog(string authorization)
        {
            try
            {
                if (string.IsNullOrEmpty(authorization)
                    || !AuthenticationHeader.GetAccessToken(authorization, out string token, out string _)
                    || !CmnAccessToken.VerifyAccessToken(token, out ClaimsIdentity identity))
                {
                    return null;
                }

                Claim aud = identity.FindFirst(OAuth2AndOIDCConst.UrnAudienceClaim);
                ApplicationUser user = CmnAccessToken.UserOf(identity, aud == null ? null : aud.Value);

                return user == null ? null : user.UserName;
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>nbf の時刻のずれを、どこまで許すか（秒。#294）</summary>
        private const long NbfLeewaySeconds = 60;

        /// <summary>nbf を確かめる（RFC 7519 §4.1.5。#294）</summary>
        /// <param name="tokenClaimSet">payload</param>
        /// <returns>使ってよい時刻なら true</returns>
        /// <remarks>
        /// **nbf より前のトークンは受けない。** 複数台の時刻のずれを `NbfLeewaySeconds` まで許す。
        /// **無い nbf は確かめない**（この認可サーバは必ず書くが、過去の形を壊さない）。
        ///
        /// **読み方は Open棟梁 の `VerifyNbfClaim`**（OpenTouryo#647・#661。#337）。
        /// **あちらは時計のずれを取らず、無い nbf も false にする**ので、
        /// 無いことを先に見て、**いまの時刻に `NbfLeewaySeconds` を足して渡す。**
        ///
        /// **読めない nbf は断る**（#337）。以前は `long.TryParse` で読み、
        /// **小数の nbf を読めず「確かめない」に倒れていた**（OpenTouryo#661 に書いた食い違い）。
        /// 署名を確かめた後なので、読めない nbf が来るのは、この認可サーバが書いたものではないときだけである。
        /// </remarks>
        private static bool VerifyNbf(Dictionary<string, object> tokenClaimSet)
        {
            if (!tokenClaimSet.TryGetValue(OAuth2AndOIDCConst.nbf, out object nbf) || nbf == null)
            {
                return true;
            }

            return CmnJwtToken.VerifyNbfClaim(
                CmnAccessToken.ToClaimToken(nbf),
                DateTimeOffset.UtcNow.ToUnixTimeSeconds() + CmnAccessToken.NbfLeewaySeconds);
        }

        /// <summary>`Dictionary` で読んだクレームの値を、JToken にする（#337）</summary>
        /// <param name="value">値（null 可）</param>
        /// <returns>JToken（null なら null）</returns>
        /// <remarks>
        /// **`JsonConvert.DeserializeObject&lt;Dictionary&lt;string, object&gt;&gt;` は、
        /// 数値を `long`・`double`、文字列を `string` で返す。** それを、Open棟梁 の
        /// `VerifyExpClaim`・`VerifyNbfClaim` が受ける形（Integer・Float・String）に戻す。
        /// 日付の形の文字列は `DateTime` で来て、Date の JToken になる（NumericDate として読めず、false になる）。
        /// </remarks>
        private static JToken ToClaimToken(object value)
        {
            return (value == null) ? null : JToken.FromObject(value);
        }

        #endregion
    }
}
