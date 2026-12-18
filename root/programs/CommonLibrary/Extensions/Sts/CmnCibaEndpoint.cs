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
//* クラス名        ：CmnCibaEndpoint
//* クラス日本語名  ：CmnCibaEndpoint（ライブラリ）の CIBA の受付
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/29  玄人 幸道         新規（CmnEndpoints.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         壊れた request で 500 にしない。文言・定数の置き場所・using を直した（#294）
//*  2026/10/29  玄人 幸道         poll では client_notification_token を要らず、binding_message を任意にした（#294）
//*  2026/10/30  玄人 幸道         CIBA の requested_expiry を検証し、上限で頭を打つ（CibaExpiresIn）（#294）
//*  2026/11/01  玄人 幸道         TokenProviders/CmnEndpoints.Ciba.cs（partial）から、Extensions/Sts の別のクラスとして移した（#321）
//*  2026/11/06  玄人 幸道         request の検証を、aud を渡す版の RequestObject.VerifyCiba にした（OpenTouryo#653。#336）
//*  2026/11/06  玄人 幸道         クレームを Open棟梁 の TryGetStringClaim で取り出し、要求を日付に変えずに読む。任意のクレームも、読めなければ断る（OpenTouryo#662。#337）
//*  2026/11/14  玄人 幸道         client_assertion の aud に、CIBA の口の URL も受ける（CIBA Core 1.0 §7.1。#371）
//*  2026/11/15  玄人 幸道         CIBA の署名した要求を PS256 でも受ける（JWS を受ける RequestObject.VerifyCiba。#395）
//*  2026/11/17  玄人 幸道         CIBA の署名した要求の寿命を 60 分までにした（FAPI-CIBA ID1 §5.2.2 の 9。#388）
//*  2026/11/17  玄人 幸道         CIBA の口の aud は CIBA Core 1.0 §7.1 に従うことを書いた（RFC 10070 は CIBA を更新していない。#398）
//*  2026/11/19  玄人 幸道         CIBA の署名した要求の検証鍵に jwks_uri の鍵も加え、jwks_uri の登録を鍵の登録として数えるようにした（#408）
//*  2026/11/20  玄人 幸道         nbf を、Open棟梁 と同じ時計のずれの許容幅（ClockSkewSeconds）で確かめる（OpenTouryo#689。#412）
//*  2026/12/06  玄人 幸道         error_description を地域化せずに引く（ErrorDescriptions.Of。RFC 6749 §5.2。#474）
//*  2026/12/08  玄人 幸道         クライアント認証の証明を登録種別で確かめ、fapi_ciba の client_secret の認証を断る（FAPI-CIBA §5.2.2。#501）
//*  2026/12/12  玄人 幸道         制御文字を含む binding_message を invalid_binding_message で断る（PostgreSQL のストアだけ NUL 文字で 500 になっていた。#523）
//*  2026/12/12  玄人 幸道         署名した要求の iss を、署名の検証の前に照合し、検証は期待する client_id を受ける Open棟梁 の版にした（CIBA Core §7.1.1。OpenTouryo#780。#529）
//*  2026/12/17  玄人 幸道         fapi_ciba の登録の要求は、binding_message が無い・空白だけなら invalid_request で断る（FAPI-CIBA ID1 §5.2.2。#543）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;
using Touryo.Infrastructure.Public.Security.Jwt;

namespace MultiPurposeAuthSite.Extensions.Sts
{
    /// <summary>CmnCibaEndpoint（CIBA の受付）</summary>
    /// <remarks>
    /// **以前は `TokenProviders/CmnEndpoints` の partial（`CmnEndpoints.Ciba.cs`）だった**（#321 で移した）。
    /// **本体の部品は `CmnEndpoints.` を付けて呼ぶ**（クライアント認証・`CheckClientMode` など）。
    /// </remarks>
    public static class CmnCibaEndpoint
    {
        /// <summary>error : invalid_binding_message（CIBA Core §13。Open棟梁 の OAuth2AndOIDCConst に無い。#523）</summary>
        public const string InvalidBindingMessage = "invalid_binding_message";

        #region AuthZ(N)Endpoint

        #region ReceiveCibaRequest

        /// <summary>
        /// CIBA の認証要求を受け取る（#233）
        /// </summary>
        /// <param name="client_id">client_id（client_secret_basic / post）</param>
        /// <param name="client_secret">client_secret（client_secret_basic / post）</param>
        /// <param name="assertion">client_assertion（private_key_jwt）</param>
        /// <param name="x509">クライアント証明書（mTLS）</param>
        /// <param name="request">署名付き JWT（CIBA Core §7.1.1）</param>
        /// <param name="request_uri">/ros に預けたものの参照（独自拡張。後方互換）</param>
        /// <param name="payload">要求の中身</param>
        /// <param name="err">error</param>
        /// <param name="errDescription">error_description</param>
        /// <returns>受け取れたか</returns>
        /// <remarks>
        /// **CIBA Core が定めているのは `request`（署名付き JWT）を直接送る形**（§7.1.1）で、
        /// **`request_uri` にあたる仕組みは無い。**
        /// これまでは `/ros` に預けて `request_uri` を渡す独自の形だけを受け付けており、
        /// 標準の CIBA クライアントからは使えなかった。
        ///
        /// **両方を受け付ける。** `request` があればそちらを使う（下位互換のため `request_uri` も残す）。
        /// `request_uri` の受け口は、`/ros` の廃止（#229 の完了報告を参照）と合わせて外す。
        ///
        /// 署名の検証は、登録された `jwk_ecdsa_publickey` で行う（FAPI-CIBA は ES256）。
        ///
        /// **クライアント認証も、ここで行う**（CIBA Core §7.1 : MUST。#234 の段階 3）。
        /// 以前は署名だけで識別しており、`/token` や `/device_authz` と違って
        /// `ClientAuthentication` を呼んでいなかった。
        /// </remarks>
        public static bool ReceiveCibaRequest(
            string client_id, string client_secret, string assertion, X509Certificate2 x509,
            string request, string request_uri,
            out JObject payload, out string err, out string errDescription)
        {
            payload = null;
            err = OAuth2AndOIDCConst.invalid_request;
            errDescription = "";

            #region クライアント認証（CIBA Core 7.1 : MUST）

            bool authned = false;
            ClientModePolicy.Proof proof = ClientModePolicy.Proof.None;

            if (!string.IsNullOrEmpty(assertion))
            {
                // private_key_jwt（FAPI-CIBA が求める方式）
                //  **aud に、この口（Backchannel Authentication Endpoint）の URL とトークン エンドポイントの URL も受ける**（CIBA Core 1.0 §7.1 の MUST。#371）。
                //    **ほかの口は issuer だけ**（RFC 10070 §4・§5）。**RFC 10070 は CIBA を更新していないので、CIBA Core に従う**（#398）。
                authned = CmnEndpoints.ClientAuthentication(
                    assertion,
                    Config.OAuth2AuthorizationServerEndpointsRootURI + Config.CibaAuthorizeEndpoint,
                    out client_id, ref x509, out proof);
            }
            else
            {
                // client_secret（basic / post）または mTLS
                authned = CmnEndpoints.ClientAuthentication(
                    client_id, client_secret, ref x509, out proof);
            }

            if (!authned)
            {
                // CIBA Core 13 : クライアント認証の失敗は invalid_client（401）
                err = OAuth2AndOIDCConst.invalid_client;
                errDescription = "Invalid credential.";
                return false;
            }

            //  **CIBA を使える登録種別なら、その証明を許すかも、ここで確かめる**（#501）。
            //    **fapi_ciba は、クライアント認証を MTLS か private_key_jwt に限る**（FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14）。
            //    **以前は、どの証明でも受け、トークンの要求も証明を問わなかった。**
            //    **利用者にプッシュ通知を届ける前に断る**（トークンの時点では、承認させた後で失敗する）。
            //    CIBA を使えない登録種別・登録の無いクライアントは、従来どおり `ValidateCibaAuthZReqParam` が断る（`FA-5.*`）。
            //    CIBA Core 13 : このクライアントに許されていない要求は unauthorized_client。
            string clientModeString = Helper.GetInstance().GetClientMode(client_id);

            if (ClientModePolicy.MayUse(clientModeString, ClientModePolicy.Flow.Ciba)
                && ClientModePolicy.TryParse(clientModeString, out OAuth2AndOIDCEnum.ClientMode clientMode)
                && !ClientModePolicy.IsAllowed(clientMode, ClientModePolicy.Flow.Ciba, proof))
            {
                err = OAuth2AndOIDCConst.unauthorized_client;
                errDescription = "This client authentication is not allowed for CIBA.";
                return false;
            }

            #endregion

            if (!string.IsNullOrEmpty(request))
            {
                // **CIBA Core §7.1.1 : 署名した認証要求を request で受け取る。**
                //   **JWT でない・payload がオブジェクトでない値を渡されても、例外にしない**（#185 / #241 と同じ方針）。
                //   **以前は base64 の復号だけを守っていて、JSON の配列や文字列でない `iss` で 500 になった**（#294）。
                //   **日付の形の文字列を、日付に変えずに読む**（#337）。クレームは `TryGetStringClaim` で文字列として取り出すため
                //   （`binding_message` などが、たまたま日付の形のときに読めなくなる。OpenTouryo#662）。
                JObject unverified = JwtUtil.TryReadPayloadAsIs(request);

                if (unverified == null)
                {
                    errDescription = "The request is not a JWT.";
                    return false;
                }

                string unverifiedIss = JwtUtil.StringClaimOf(unverified, OAuth2AndOIDCConst.iss);

                if (string.IsNullOrEmpty(unverifiedIss))
                {
                    errDescription = "The request has no iss.";
                    return false;
                }

                // 署名の検証に使う公開鍵は、登録（iss ＝ client_id）から引く。
                //   **登録の値が壊れていても例外にしない**（`DecodeRegisteredJwk` は空を返す。#294）。
                //   **`jwks_uri` の登録も、鍵の登録として数える**（#408。以前は列の鍵だけを見て、`jwks_uri` のクライアントを invalid_client で断った）。
                if (string.IsNullOrEmpty(JwtUtil.DecodeRegisteredJwk(Helper.GetInstance().GetJwkECDsaPublickey(unverifiedIss)))
                    && string.IsNullOrEmpty(JwtUtil.DecodeRegisteredJwk(Helper.GetInstance().GetJwkRsaPublickey(unverifiedIss)))
                    && string.IsNullOrEmpty(Helper.GetInstance().GetJwksUri(unverifiedIss)))
                {
                    // 鍵を登録していないクライアント（CIBA Core 13 : invalid_client）
                    err = OAuth2AndOIDCConst.invalid_client;
                    errDescription = ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.Invalid_client_id));
                    return false;
                }

                //  **検証鍵は、ヘッダの alg（PS256・ES256）と登録の鍵で決める**（#395。以前は EC の鍵による ES256 だけ）。
                //    **alg が受ける一覧に無い・alg に合う鍵が無ければ、検証できない**（下の invalid_request）。
                //    **`jwks_uri` の鍵も候補にし、順に試す**（#408）。
                List<JWS> jws = CmnRequestObjectEndpoint.SelectCibaVerifyingJws(unverifiedIss, request);

                //  **iss の照合を、署名の検証の前に行う**（#529）。
                //    **署名の検証（部品の版）も iss を照合する**（CIBA Core §7.1.1。OpenTouryo#780）ので、
                //    **先に部品で断られると、エラーが invalid_request の「iss does not match」でなくなる。**
                //    **値は署名を確かめる前のもの**だが、断る向きにしか使わない（通すかは、下の署名の検証で決める）。
                if (!CmnCibaEndpoint.VerifyCibaRequestIssuer(client_id, unverified, ref err, ref errDescription))
                {
                    return false;
                }

                //  **aud は issuer**（CIBA Core §7.1.1。#336）。`ValidateCibaAuthZReqParam` も同じ値を確かめている。
                //  **iss は、認証したクライアントと照合する**（部品の版。上の照合と二重にする。#529）。
                if (!CmnRequestObjectEndpoint.VerifyCibaWithAny(request, jws, client_id, out string _))
                {
                    errDescription = "The request is not verified.";
                    return false;
                }

                payload = unverified;
                return true;
            }

            if (!string.IsNullOrEmpty(request_uri))
            {
                // **独自拡張（後方互換）。** /ros に預けたものを引く。
                string json = RequestObjectProvider.Get(
                    request_uri.Replace(OAuth2AndOIDCConst.UrnRequestUriBase, ""));

                // 存在しない・期限切れの request_uri では空になる（#185 / #188）。
                //   **預けたものは /ros が検証した JSON**なので、オブジェクトである。
                //   **日付の形の文字列を、日付に変えずに読む**（#337。`request` の経路と同じ）。
                payload = JwtUtil.TryParseObjectAsIs(json);

                if (payload == null)
                {
                    errDescription = "Invalid request_uri.";
                    return false;
                }

                return CmnCibaEndpoint.VerifyCibaRequestIssuer(
                    client_id, payload, ref err, ref errDescription);
            }

            errDescription = "request or request_uri is required.";
            return false;
        }

        #endregion

        #region VerifyCibaRequestIssuer

        /// <summary>認証したクライアントと、要求の iss が同じかを確かめる（#234 の段階 3）</summary>
        /// <param name="client_id">クライアント認証で確かめた client_id</param>
        /// <param name="payload">要求の中身</param>
        /// <param name="err">error</param>
        /// <param name="errDescription">error_description</param>
        /// <returns>同じなら true</returns>
        /// <remarks>
        /// **認証を入れただけでは足りない。**
        /// CIBA Core §7.1.1 は `iss` を「クライアントの client_id」と定めており、
        /// これを確かめないと、**自分の資格情報で認証し、他人の要求を代わりに送れる**。
        /// （要求の署名は、その他人の鍵で正しく検証できてしまう）
        /// </remarks>
        private static bool VerifyCibaRequestIssuer(
            string client_id, JObject payload, ref string err, ref string errDescription)
        {
            if ((string)payload[OAuth2AndOIDCConst.iss] != client_id)
            {
                // CIBA Core 13 : invalid_request
                err = OAuth2AndOIDCConst.invalid_request;
                errDescription = "The iss does not match the authenticated client.";
                return false;
            }

            return true;
        }

        #endregion

        #region ConsumeCibaJti

        /// <summary>使い切りにした CIBA の jti を記録するキーの接頭辞（#234 の段階 2 / #243）</summary>
        /// <remarks>
        /// **短くしてある**（`ciba:jti:` から `ciba:` へ。#243）。
        /// 記録先の `Urn` は **38 文字**（GUID 用）なので、桁を使い切らないようにする。
        /// </remarks>
        private const string CibaJtiKeyPrefix = "ciba:";

        /// <summary>CIBA の認証要求を使い切りにする（#234 の段階 2）</summary>
        /// <param name="jti">署名した認証要求の一意な識別子</param>
        /// <returns>まだ使われていなければ true（使ったものとして記録する）</returns>
        /// <remarks>
        /// **記録先は Request Object のストアを使い回す。**
        /// #188 で入れた有効期限（`RequestObjectExpireTimeSpanFromSeconds`。既定 300 秒）と
        /// 掃除がそのまま効き、**新しい表を作らずに済む**（DDL を 3 方言とも変えなくてよい）。
        /// 名前と用途がずれるので、**キーに接頭辞を付けて**、Request Object 本体と混ざらないようにする。
        ///
        /// **保持は、このストアの有効期限まで。**
        /// 要求の `exp` がそれより長いと、記録が消えた後は同じ `jti` を受け付ける。
        /// （既定では、要求の `exp` を 300 秒以内にしておけば隙間は無い）
        ///
        /// **厳密な排他はしていない。** 同じ `jti` の要求が同時に届くと、
        /// 両方が「まだ使われていない」と判定され得る。
        /// 防ぎたいのは繰り返しの再送で、同時到着はそれに当たらない。
        ///
        /// **キーは固定長にする**（#243）。`jti` をそのまま繋ぐと、
        /// 記録先の `Urn`（**38 文字**。3 方言とも）に入らず、
        /// **DB ストアでは書き込みが失敗して HTTP 500 になっていた**
        /// （`mem` は辞書なので桁の制限が無く、気づけなかった）。
        /// **`jti` はクライアントが決める値で長さの上限が無い**ため、桁を広げるだけでは足りない。
        ///
        /// **元の `jti` は値として残す**（`Value` は可変長）。
        /// キーを見ただけでは分からなくなるが、記録を読めば再送の調査はできる。
        /// </remarks>
        private static bool ConsumeCibaJti(string jti)
        {
            string key = CmnCibaEndpoint.CibaJtiKey(jti);

            if (!string.IsNullOrEmpty(RequestObjectProvider.Get(key)))
            {
                // 既に使われている（期限内）。
                return false;
            }

            // **期限切れで読めなくなった行が、まだ残っていることがある**（掃除は間隔を空けて行う）。
            //   そのまま Create すると、DBMS では主キーの重複になる。先に消しておく。
            RequestObjectProvider.Delete(key);

            // **元の jti を値に入れる**（#243）。キーは要約なので、ここが手掛かりになる。
            RequestObjectProvider.Create(key, jti);

            return true;
        }

        /// <summary>CIBA の jti を記録するキーを作る（固定長。#243）</summary>
        /// <param name="jti">署名した認証要求の一意な識別子</param>
        /// <returns>キー（`ciba:` ＋ 22 文字 ＝ 27 文字）</returns>
        /// <remarks>
        /// **SHA-256 の先頭 16 バイトを Base64URL にする**（22 文字）。
        /// 接頭辞と合わせて 27 文字で、`Urn` の 38 文字に収まる。
        ///
        /// **衝突は考えなくてよい。** 128 ビットの要約で、
        /// 仮に衝突しても「別の `jti` を使用済みと見なす」（**安全側**）にしかならない。
        /// 暗号学的な強度を要する用途ではない（秘密は含まず、当てても得が無い）。
        /// </remarks>
        private static string CibaJtiKey(string jti)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] hash = sha256.ComputeHash(
                    CustomEncode.StringToByte(jti ?? "", CustomEncode.UTF_8));

                byte[] head = new byte[16];
                Array.Copy(hash, head, head.Length);

                return CmnCibaEndpoint.CibaJtiKeyPrefix + CustomEncode.ToBase64UrlString(head);
            }
        }

        #endregion

        #region ValidateAuthZCibaReqParam

        /// <summary>auth_req_id の有効期間（秒）を決める（#294）</summary>
        /// <param name="requested_expiry">要求の requested_expiry（`ValidateCibaAuthZReqParam` で検証済み。無ければ空）</param>
        /// <returns>有効期間（秒）</returns>
        /// <remarks>
        /// **`CibaExpireTimeSpanFromSeconds` を上限にする**（CIBA Core §7.1 は、要求の値を「望み」としている）。
        /// **無ければ、その上限を使う**（従来どおり）。
        /// </remarks>
        public static int CibaExpiresIn(string requested_expiry)
        {
            int max = Config.CibaExpireTimeSpanFromSeconds;

            if (!string.IsNullOrEmpty(requested_expiry)
                && int.TryParse(requested_expiry, out int seconds) && 0 < seconds)
            {
                return Math.Min(seconds, max);
            }

            return max;
        }

        /// <summary>ValidateCibaAuthZReqParam</summary>
        /// <param name="json">JObject</param>
        /// <param name="client_id">string</param>
        /// <param name="scope">string</param>
        /// <param name="client_notification_token">string</param>
        /// <param name="binding_message">string</param>
        /// <param name="user_code">string</param>
        /// <param name="requested_expiry">string</param>
        /// <param name="login_hint">string</param>
        /// <param name="err">string</param>
        /// <param name="errDescription">string</param>
        /// <returns>成功 or 失敗</returns>
        public static bool ValidateCibaAuthZReqParam(
            JObject json, out string client_id, out string scope,
            out string client_notification_token, out string binding_message,
            out string user_code, out string requested_expiry, out string login_hint,
            out string err, out string errDescription)
        {
            #region 定義
            string aud = "";
            string exp = "";
            //string iat = "";
            string nbf = "";
            string jti = "";            
            #endregion

            #region 初期化
            client_id = "";
            scope = "";
            client_notification_token = "";
            binding_message = "";
            user_code = "";
            requested_expiry = "";
            login_hint = "";

            err = OAuth2AndOIDCConst.invalid_request;
            errDescription = "";
            #endregion

            #region 取得 → チェック
            // iss → client_id
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.iss,
                out client_id, out err, out errDescription))
            {
                return false;
            }
            else
            {
                string clientName = Helper.GetInstance().GetClientName(client_id);

                if (string.IsNullOrEmpty(clientName))
                {
                    // 登録されていないクライアント（CIBA Core 13 : invalid_client）。以前はコードが空だった（#196）。
                    err = OAuth2AndOIDCConst.invalid_client;
                    errDescription = ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.Invalid_client_id));
                    return false;
                }

                // **登録で許されたグラントか**（RFC 7591 §2 の `grant_types`。#307 の段階 1）。
                //   **ここでも見る** — **利用者にプッシュ通知を届ける前に断る**ため
                //   （下の `MayUse` と同じ理屈）。**登録が無ければ絞らない。**
                if (!CmnEndpoints.CheckClientGrantType(client_id, ClientModePolicy.Flow.Ciba))
                {
                    err = OAuth2AndOIDCConst.unauthorized_client;
                    errDescription = "This grant_type is not registered for this client.";
                    return false;
                }

                // **登録種別で CIBA を使えるか（#224 の段階 2）。**
                //   以前はトークンの時点（GrantCiba）で初めて拒否していたため、
                //   利用者にプッシュ通知が届き、承認させた後で失敗していた。
                //   CIBA Core 13 : このクライアントに許されていない要求は unauthorized_client。
                if (!ClientModePolicy.MayUse(
                    Helper.GetInstance().GetClientMode(client_id), ClientModePolicy.Flow.Ciba))
                {
                    err = OAuth2AndOIDCConst.unauthorized_client;
                    errDescription = "This client is not allowed to use CIBA.";
                    return false;
                }
            }
            // aud
            // **CIBA Core 7.1.1 : aud は OP の Issuer Identifier でなければならない（#234 の段階 1）。**
            //   以前は取り出しも検証もしていなかった（この行はコメントだけだった）。
            //   見ないと、**別の認可サーバ宛てに作られた要求**を、
            //   同じクライアントの鍵が登録されているこの IdP でも受け付けてしまう。
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.aud,
                out aud, out err, out errDescription))
            {
                return false;
            }
            else
            {
                if (aud != CmnServerParams.IssuerId)
                {
                    // CIBA Core 13 : invalid_request
                    err = OAuth2AndOIDCConst.invalid_request;
                    errDescription = "The aud is not the issuer identifier.";
                    return false;
                }
            }
            // exp
            if (!CmnCibaEndpoint.GetCibaClaim(
                    json, OAuth2AndOIDCConst.exp,
                    out exp, out err, out errDescription))
            {
                return false;
            }
            else
            {
                if (!CmnJwtToken.VerifyExp(exp))
                {
                    // CIBA Core 13 : invalid_request。以前はコードが空だった（#196）。
                    err = OAuth2AndOIDCConst.invalid_request;
                    errDescription = "The request is expired.";
                    return false;
                }
            }
            // iat
            // nbf
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.nbf,
                out nbf, out err, out errDescription))
            {
                return false;
            }
            else
            {
                // **時計のずれの許容幅（CmnJwtToken.ClockSkewSeconds。既定 10 秒）までは、未来の nbf を受ける**
                //   （FAPI 2.0 Security Profile §5.3.2.1 の 13。Open棟梁 の VerifyCiba・RequestObject.Verify と同じ幅。OpenTouryo#689。#412）。
                //   **以前は許容幅なしの VerifyNbf だった**ので、部品が受けた要求を、ここで断っていた。
                //   **exp には許容幅を取らない**（上の VerifyExp。過ぎた exp は、ずれで救わない）。
                if (!CmnJwtToken.VerifyNbfClaimWithClockSkew(
                    json[OAuth2AndOIDCConst.nbf], DateTimeOffset.Now.ToUnixTimeSeconds()))
                {
                    // CIBA Core 13 : invalid_request。以前はコードが空だった（#196）。
                    err = OAuth2AndOIDCConst.invalid_request;
                    errDescription = "The request is not yet valid.";
                    return false;
                }
            }
            // **寿命は 60 分まで**（FAPI-CIBA ID1 §5.2.2 の 9「limit the lifetime of the request to no more than 60 minutes」。#388）。
            //   **nbf が 60 分より前でなく、exp が nbf から 60 分以内**（PAR・/ros の FAPI の登録の確かめ `VerifyFapiTimeClaims` と同じ形。#336）。
            //   **CIBA のすべての要求に掛ける**（CIBA は fapi_ciba の登録にしか許していないので、上の ClientModePolicy と同じ範囲になる）。
            //   **過ぎていないか・始まっているかは、上の VerifyExp・VerifyNbfClaimWithClockSkew が見る。**
            if (!CmnCibaEndpoint.IsWithinCibaRequestLifetime(json))
            {
                // CIBA Core 13 : invalid_request
                err = OAuth2AndOIDCConst.invalid_request;
                errDescription = "The lifetime of the request must not exceed 60 minutes.";
                return false;
            }
            // jti
            // **同じ要求を二度受け付けない（#234 の段階 2）。**
            //   CIBA Core 7.1.1 は jti を「署名した認証要求の一意な識別子」としている。
            //   見ないと、**同じ要求 JWT を exp まで何度でも送り直せる**（利用者に通知が繰り返し届く）。
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.jti,
                out jti, out err, out errDescription))
            {
                return false;
            }
            else
            {
                if (!CmnCibaEndpoint.ConsumeCibaJti(jti))
                {
                    // CIBA Core 13 : invalid_request
                    err = OAuth2AndOIDCConst.invalid_request;
                    errDescription = "The jti was already used.";
                    return false;
                }
            }
            // scope
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.scope,
                out scope, out err, out errDescription))
            {
                return false;
            }
            else
            {
                if (!scope.Split(' ').Any(x => x == OAuth2AndOIDCConst.Scope_Openid))
                {
                    // OIDC無効（CIBA Core 13 : invalid_scope）。以前はコードが空だった（#196）。
                    err = OAuth2AndOIDCConst.invalid_scope;
                    errDescription = string.Format(
                        "CIBA is required {0} value in scope param.",
                        OAuth2AndOIDCConst.Scope_Openid);

                    return false;
                }
            }
            // client_notification_token
            //   **poll では要らない**（CIBA Core §7.1 : ping / push のときだけ REQUIRED）。
            //   **この実装は poll だけを扱う**（Discovery の `backchannel_token_delivery_modes_supported`）。
            //   **以前は必須にしていた**ので、**標準の poll のクライアントが invalid_request で断られた**（#294）。
            //   ※ `/ros` は、これの有無で CIBA かどうかを見分ける（`RegisterRequestObject`）ので、
            //     **`request_uri` の経路では、在ることになる。**
            //
            //  **任意のクレームも、在って読めなければ断る**（CIBA Core §7.1 / §13 : invalid_request。#337）。
            //    値がオブジェクト・配列だと `TryGetStringClaim` は false を返す。**戻り値を見ないと、無いものとして受けてしまう**
            //    （`requested_expiry` は "abc" を断るのに、{} は既定の期限で受けていた）。
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.client_notification_token,
                out client_notification_token, out err, out errDescription, nullable: true))
            {
                return false;
            }
            client_notification_token = client_notification_token ?? "";
            // binding_message
            //   **OPTIONAL**（CIBA Core §7.1。#294。以前は必須にしていた）。
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.binding_message,
                out binding_message, out err, out errDescription, nullable: true))
            {
                return false;
            }
            binding_message = binding_message ?? "";
            //  **制御文字（NUL・改行・タブなど。Unicode の Cc）を含む binding_message は断る**（#523）。
            //    認証デバイスの画面と通知に出す平文である（CIBA Core §7.1 : a limited set of plain text characters）。
            //    **以前は PostgreSQL のストアだけ、NUL 文字で保管のところが 500 になっていた**（ほかのストアは受けて通知に載せていた）。
            //    ストアによらず、CIBA Core §13 の invalid_binding_message（400）で断る。
            if (binding_message.Any(char.IsControl))
            {
                err = CmnCibaEndpoint.InvalidBindingMessage;
                errDescription = "The binding_message must not contain control characters.";
                return false;
            }
            //  **fapi_ciba の登録の要求は、binding_message を求める**（FAPI-CIBA ID1 §5.2.2 の
            //    「一意の認可の文脈があることを確かめるか、binding_message を求める」。#543）。
            //    **以前は CIBA Core §7.1 の OPTIONAL のまま、無い要求も受けていた。**
            //    「一意の認可の文脈」は仕様が形を決めておらず、MPAS には確かめる手段が無いので、binding_message を求める。
            //    binding_message は、消費デバイス（POS の端末など）と認証デバイスの取引を結び付けて利用者に示すもの。
            //    **無い・空白だけなら、人の判断で invalid_request**（CIBA Core §13 の「必須のパラメタが無い」）。
            //    値が誤っているとき（制御文字。上）は invalid_binding_message のまま。
            //    **CIBA は fapi_ciba の登録にしか許していない**（ClientModePolicy の表）ので、実際にはすべての要求に当たる。
            if (string.IsNullOrWhiteSpace(binding_message)
                && ClientModePolicy.TryParse(Helper.GetInstance().GetClientMode(client_id), out OAuth2AndOIDCEnum.ClientMode bindingClientMode)
                && bindingClientMode == OAuth2AndOIDCEnum.ClientMode.fapi_ciba)
            {
                err = OAuth2AndOIDCConst.invalid_request;
                errDescription = "The binding_message is required for this client.";
                return false;
            }
            // user_code
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.user_code,
                out user_code, out err, out errDescription, nullable: true))
            {
                return false;
            }
            // requested_expiry
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.requested_expiry,
                out requested_expiry, out err, out errDescription, nullable: true))
            {
                return false;
            }

            //  **正の整数でなければ断る**（CIBA Core §7.1 : 秒数の正の整数。#294）。
            //    **以前は検証せず**、読めない値は `int.TryParse` が 0 にして、**作った瞬間に期限が切れていた。**
            //    **上限は `CibaExpiresIn` で頭を打つ**（大きな値で、待ちの要求を長く残させない）。
            if (!string.IsNullOrEmpty(requested_expiry)
                && (!int.TryParse(requested_expiry, out int requestedSeconds) || requestedSeconds <= 0))
            {
                err = OAuth2AndOIDCConst.invalid_request;
                errDescription = "requested_expiry must be a positive integer.";
                return false;
            }
            // login_hint
            if (!CmnCibaEndpoint.GetCibaClaim(
                json, OAuth2AndOIDCConst.login_hint,
                out login_hint, out err, out errDescription))
            {
                return false;
            }

            return true;
        }

        /// <summary>CIBA の署名した要求の寿命の上限（秒）。FAPI-CIBA ID1 §5.2.2 の 9（#388）</summary>
        private const long CibaRequestMaxLifetimeSeconds = 60 * 60;

        /// <summary>CIBA の署名した要求の寿命が 60 分以内か（#388）</summary>
        /// <param name="json">要求の中身（exp・nbf が在ることは確かめた後であること）</param>
        /// <returns>nbf が 60 分より前でなく、exp が nbf から 60 分以内なら true（読めなければ false）</returns>
        /// <remarks>
        /// **読み方は Open棟梁 の `CmnJwtToken.TryReadNumericDate`**（PAR・/ros の `VerifyFapiTimeClaims` と同じ。#336）。
        /// **文字列の数値も受ける**（この経路の `exp`・`nbf` は、従来から文字列として読んで確かめている。寿命の上限だけを足す）。
        /// </remarks>
        private static bool IsWithinCibaRequestLifetime(JObject json)
        {
            if (!CmnJwtToken.TryReadNumericDate(json[OAuth2AndOIDCConst.exp], true, out decimal exp)
                || !CmnJwtToken.TryReadNumericDate(json[OAuth2AndOIDCConst.nbf], true, out decimal nbf))
            {
                return false;
            }

            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            return nbf >= now - CmnCibaEndpoint.CibaRequestMaxLifetimeSeconds
                && exp - nbf <= CmnCibaEndpoint.CibaRequestMaxLifetimeSeconds;
        }

        /// <summary>CIBA の認証リクエストのクレームを取り出す（CmnJwtToken.TryGetStringClaim の包み）</summary>
        /// <param name="json">JObject</param>
        /// <param name="key">クレーム名</param>
        /// <param name="value">値</param>
        /// <param name="err">error</param>
        /// <param name="errDescription">error_description</param>
        /// <param name="nullable">省略できるクレームか</param>
        /// <returns>取り出せたか（省略できるクレームが無い場合も true）</returns>
        /// <remarks>
        /// **Open棟梁 の `TryGetStringClaim` は、無い・読めないクレームを invalid_request で返す**（CIBA Core 13。OpenTouryo#662）。
        /// 以前の `CheckClaims` は server_error を返したので、ここで invalid_request に付け替えていた（#196）。
        ///
        /// **`CheckClaims` からの違い**（#337）：
        /// - 必須のクレームが明示的な null なら、無いのと同じに断る（以前は値を null として通した）
        /// - 値がオブジェクト・配列なら、例外にせず読めないものとして断る（**任意のクレームでも、在って読めなければ断る**）
        /// - 数値は、カルチャに依らない字面になる（`requested_expiry` など）
        /// - **日付の形の文字列は読めない**ので、payload は日付に変えずに読む（`JwtUtil.TryReadPayloadAsIs`）
        /// </remarks>
        private static bool GetCibaClaim(JObject json, string key,
            out string value, out string err, out string errDescription, bool nullable = false)
        {
            return CmnJwtToken.TryGetStringClaim(
                json, key, !nullable, out value, out err, out errDescription);
        }
        #endregion

        #endregion

        #endregion
    }
}