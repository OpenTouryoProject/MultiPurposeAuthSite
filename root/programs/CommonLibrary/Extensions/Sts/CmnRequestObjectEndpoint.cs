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
//* クラス名        ：CmnRequestObjectEndpoint
//* クラス日本語名  ：CmnRequestObjectEndpoint（ライブラリ）の Request Object・PAR
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/29  玄人 幸道         新規（CmnEndpoints.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         文字列でない iss・壊れた鍵の登録で 500 にしない。using を整理した（#294）
//*  2026/10/29  玄人 幸道         PAR の Request Object の client_id を、認証したクライアントと照合する（C-41。#294）
//*  2026/10/29  玄人 幸道         /ros の Request Object の client_id を、署名したクライアントと照合する（F5。#294）
//*  2026/10/31  玄人 幸道         /par の claims を JSON のオブジェクトとして預ける。読めなければ invalid_request（#294）
//*  2026/10/31  玄人 幸道         /ros と PAR の Request Object も、claims がオブジェクトでなければ断る（#294）
//*  2026/11/01  玄人 幸道         TokenProviders/CmnEndpoints.RequestObject.cs（partial）から、Extensions/Sts の別のクラスとして移した（#321）
//*  2026/11/06  玄人 幸道         /ros と PAR の Request Object の aud を issuer と照合する。FAPI の登録は exp・nbf を必須にし、寿命を 60 分以内に限る（#336）
//*  2026/11/06  玄人 幸道         exp・nbf を Open棟梁 の TryReadNumericDate で読む。invalid_request_object を Open棟梁 の定数にし、根拠を RFC 9101 §7 に直した（#337）
//*  2026/11/09  玄人 幸道         預ける Request Object に、PAR か・署名付きかの印を付ける（#346 の段階 2）
//*  2026/11/10  玄人 幸道         PAR の応答の expires_in を JSON の数値にした（#353）
//*  2026/11/13  玄人 幸道         PAR の DPoP ヘッダを確かめ、その鍵の指紋を dpop_jkt として預ける。dpop_jkt と食い違えば断る（RFC 9449 §10.1。#365）
//*  2026/11/13  玄人 幸道         認可エンドポイントと同じ検証に code_challenge_method を渡す（fapi2 の S256。#366）
//*  2026/11/13  玄人 幸道         Request Object を、登録の鍵とヘッダの alg（RS256・PS256・ES256）で検証する。FAPI の登録は PS256・ES256 に限る（#370）
//*  2026/11/14  玄人 幸道         client_assertion の aud に、PAR の口の URL も受ける（RFC 9126 §2。#371）
//*  2026/11/15  玄人 幸道         CIBA の署名した要求の検証鍵を、ヘッダの alg（PS256・ES256）と登録の鍵から選ぶ SelectCibaVerifyingJws を足した（#395）
//*  2026/11/17  玄人 幸道         PAR の検証に response_mode を渡す（fapi1 の登録の JARM。#381）
//*  2026/11/17  玄人 幸道         PAR の Request Object の中の request_uri を断るようにした（RFC 9126 §2.1。#380）
//*  2026/11/17  玄人 幸道         PAR のクライアント認証の aud を issuer だけにした（RFC 10070 §5。#398）
//*  2026/11/18  玄人 幸道         Request Object の中の認可要求の値（redirect_uri・scope・state・nonce・dpop_jkt など）が文字列でなければ（max_age は数値も受ける）、PAR・/ros で断る（#377）
//*  2026/11/18  玄人 幸道         預ける Request Object を、日付の形の文字列を日付に変えずに読む（PAR・/ros。#403）
//*  2026/11/18  玄人 幸道         PAR の署名付き Request Object の payload を、us-ascii ではなく UTF-8 で読む（#404）
//*  2026/11/19  玄人 幸道         Request Object・CIBA の要求の検証鍵に、jwks_uri から kid で引いた鍵も加え、候補を順に試すようにした（#408）
//*  2026/12/06  玄人 幸道         Request Object の検証鍵を、クライアント認証と同じ VerifyingJwsOf で選び、2048 ビットより短い RSA の鍵を使わないようにした（#477）
//*  2026/12/07  玄人 幸道         PAR で、DPoP の証明（形と nonce）をクライアント認証の前に下見する（client_assertion を使い切る前に use_dpop_nonce で断る。#472）
//*  2026/12/07  玄人 幸道         鍵の長さの判定の置き場所（Open棟梁 の JwsFactory.HasAcceptableKeyLength）をコメントに書き直した（振る舞いは変えていない。#491）
//*  2026/12/09  玄人 幸道         PAR で、クライアント認証の証明を登録種別と経路（ClientModePolicy）に突き合わせ、許されなければ unauthorized_client で断る（FAPI 1.0 Advanced §5.2.2 の 14。#503）
//*  2026/12/09  玄人 幸道         秘密を持たないクライアントの PAR を client_id だけで受け、預ける要求の PKCE を証明として登録種別と突き合わせる（RFC 9126 §2。#507）
//*  2026/12/10  玄人 幸道         預ける要求 1 件の大きさが上限を超えたら、預けずに断るようにした（RequestObjectProvider.IsWithinMaxLength。#513）
//*  2026/12/12  玄人 幸道         Request Object の検証を、期待する client_id を受ける Open棟梁 の版に移した（RFC 9101 §6.3。OpenTouryo#780。#529）。
//*  2026/12/15  玄人 幸道         Request Object・CIBA の要求の検証で、1 つの鍵を 1 つの alg でだけ使うようにした（RFC 8725 §3.1。#552）
//*  2026/12/16  玄人 幸道         request_uri を、160 ビットの暗号論的な乱数から作る（RFC 9126 §2.2・RFC 6749 §10.10。#541）
//*                                PAR は、iss・client_id の照合を署名の検証の前にも行い、断るときの説明を変えない
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.FastReflection;
using Touryo.Infrastructure.Public.Str;
using Touryo.Infrastructure.Public.Security.Jwt;

namespace MultiPurposeAuthSite.Extensions.Sts
{
    /// <summary>CmnRequestObjectEndpoint（Request Object・PAR）</summary>
    /// <remarks>
    /// **以前は `TokenProviders/CmnEndpoints` の partial（`CmnEndpoints.RequestObject.cs`）だった**（#321 で移した）。
    /// **本体の部品は `CmnEndpoints.` を付けて呼ぶ**（クライアント認証・`CheckClientMode` など）。
    /// </remarks>
    public static class CmnRequestObjectEndpoint
    {
        #region AuthZ(N)Endpoint

        #region claims の形（#294）

        /// <summary>payload の claims が、無いか JSON のオブジェクトか（#294）</summary>
        /// <param name="payload">Request Object の payload</param>
        /// <returns>無いか、オブジェクトなら true</returns>
        /// <remarks>**OIDC Core 5.5 の claims は JSON のオブジェクト**である（文字列・配列・null は受けない）。</remarks>
        private static bool IsClaimsObjectOrAbsent(JObject payload)
        {
            JToken claims = (payload == null) ? null : payload[OAuth2AndOIDCConst.claims];

            return claims == null || claims.Type == JTokenType.Object;
        }

        /// <summary>Request Object から文字列として読む値（#377）</summary>
        /// <remarks>
        /// **PAR（下の `ValidateAuthZReqParam` に渡す）・`/authorize`（`AccountController` の `request_uri` の読み込み）・
        /// `AuthorizationCodeProvider.GetAuthorizationRequestParams` が、預けた中身からこれらを `(string)` で読む。**
        /// **値を足したら、ここにも足す**（`client_id` は別に確かめている。`claims` は `IsClaimsObjectOrAbsent`）。
        /// </remarks>
        private static readonly string[] StringParams = new string[]
        {
            OAuth2AndOIDCConst.redirect_uri,
            OAuth2AndOIDCConst.response_type,
            OAuth2AndOIDCConst.response_mode,
            OAuth2AndOIDCConst.scope,
            OAuth2AndOIDCConst.state,
            OAuth2AndOIDCConst.nonce,
            OAuth2AndOIDCConst.prompt,
            OAuth2AndOIDCConst.code_challenge,
            OAuth2AndOIDCConst.code_challenge_method,
            OAuth2AndOIDCConst.dpop_jkt
        };

        /// <summary>
        /// Request Object から読む値が、無いか JSON の文字列か（`max_age` は数値も受ける。#377）
        /// </summary>
        /// <param name="payload">Request Object の payload</param>
        /// <param name="name">形の合わなかった値の名前（無ければ空）</param>
        /// <returns>どれも形が合えば（無い・null を含む）true</returns>
        /// <remarks>
        /// **以前は型を見ずに預かり、配列・オブジェクトだと、`nonce`・`prompt`・`response_mode` は PAR そのものが、
        /// `state`・`max_age`・`dpop_jkt` などはその `request_uri` で `/authorize` が 500（net48 はエラー画面）になっていた**（#377）。
        /// **数値・真偽値も断る**（`dpop_jkt` は鍵の指紋の文字列。RFC 9449 §10。以前は `"123"` として code に縛られ、引き換えられない code が出ていた）。
        /// **`max_age` だけは、文字列に加えて整数を受ける**（OIDC Core 1.0 §3.1.2.1 の秒数。Request Object では数値で書くのが普通）。
        /// **PAR・`/ros` の両方で、預かる前に確かめる**（`invalid_request_object`。RFC 9101 §7。claims の形と同じ扱い）。
        /// **`Date` も文字列として受ける**（念のため）。**PAR・`/ros` は、日付の形の文字列を日付に変えない読み方で読む**（`JwtUtil.TryParseObjectAsIs`。#403）ので、
        /// 今は `Date` は来ない。**以前は既定の読み方で、日付の形の JSON の文字列を `Date` にしていた**（OpenTouryo#662。#377 の時点）。
        /// </remarks>
        private static bool AreAuthZParamsWellTyped(JObject payload, out string name)
        {
            name = "";

            foreach (string key in CmnRequestObjectEndpoint.StringParams)
            {
                JToken value = (payload == null) ? null : payload[key];

                if (value != null
                    && value.Type != JTokenType.String && value.Type != JTokenType.Date && value.Type != JTokenType.Null)
                {
                    name = key;
                    return false;
                }
            }

            JToken maxAge = (payload == null) ? null : payload[OAuth2AndOIDCConst.max_age];

            if (maxAge != null
                && maxAge.Type != JTokenType.String && maxAge.Type != JTokenType.Date
                && maxAge.Type != JTokenType.Integer && maxAge.Type != JTokenType.Null)
            {
                name = OAuth2AndOIDCConst.max_age;
                return false;
            }

            return true;
        }

        #endregion

        #region 預けた経路の印（#346）

        /// <summary>預けた中身に付ける印：PAR で預けたか（サーバが付ける。#346）</summary>
        /// <remarks>**URN の形にして、認可要求のパラメタと重ならないようにしてある。**</remarks>
        public const string OriginPushedKey = "urn:mpas:origin:pushed";

        /// <summary>預けた中身に付ける印：署名付きの Request Object だったか（サーバが付ける。#346）</summary>
        public const string OriginSignedKey = "urn:mpas:origin:signed";

        /// <summary>預ける中身に、経路の印を付ける（#346）</summary>
        /// <param name="payload">預ける中身</param>
        /// <param name="pushed">PAR で預けたか</param>
        /// <param name="signed">署名付きの Request Object だったか</param>
        /// <remarks>
        /// **必ず上書きする。** **クライアントが同じ名前のクレーム・フォームの値を入れてきても、サーバの値が勝つ**
        /// （**入れてきた値を信じると、`/ros` の Request Object が「PAR で預けた」と名乗れる**）。
        /// </remarks>
        private static void MarkOrigin(JObject payload, bool pushed, bool signed)
        {
            payload[CmnRequestObjectEndpoint.OriginPushedKey] = pushed;
            payload[CmnRequestObjectEndpoint.OriginSignedKey] = signed;
        }

        /// <summary>預けた中身から、経路の印を読む（#346）</summary>
        /// <param name="payload">預けた中身（null なら、どちらも false）</param>
        /// <param name="pushed">PAR で預けたか</param>
        /// <param name="signed">署名付きの Request Object だったか</param>
        /// <remarks>**印が無い（この版より前に預けたもの）・真偽値でないものは false**（＝ 必須にした登録では断られる）。</remarks>
        public static void ReadOrigin(JObject payload, out bool pushed, out bool signed)
        {
            pushed = CmnRequestObjectEndpoint.IsTrue(payload, CmnRequestObjectEndpoint.OriginPushedKey);
            signed = CmnRequestObjectEndpoint.IsTrue(payload, CmnRequestObjectEndpoint.OriginSignedKey);
        }

        /// <summary>真偽値の true か</summary>
        /// <param name="payload">JObject</param>
        /// <param name="name">名前</param>
        /// <returns>true なら true</returns>
        private static bool IsTrue(JObject payload, string name)
        {
            JToken token = (payload == null) ? null : payload[name];

            return token != null && token.Type == JTokenType.Boolean && (bool)token;
        }

        #endregion

        #region 検証鍵の選択（#370）

        /// <summary>Request Object の検証鍵を、ヘッダの alg と登録の鍵から選ぶ（#370）</summary>
        /// <param name="client_id">Request Object を署名したクライアント</param>
        /// <param name="requestObject">Request Object（JWS のコンパクト形式）</param>
        /// <param name="algAllowed">ヘッダの alg を受けてよいか</param>
        /// <returns>検証鍵の候補（**決まらなければ 0 件** ＝ 検証失敗。**呼び出し元は、順に試す**）</returns>
        /// <remarks>
        /// **alg を受けてよいか**（`algAllowed`）は、次のすべてを満たすとき。
        ///
        /// | 確かめること | 根拠 |
        /// |---|---|
        /// | `CmnEndpoints.RequestObjectSigningAlgs` に在る | この実装が扱う alg（広告と同じ一覧） |
        /// | 登録の `request_object_signing_alg` が在れば、それと同じ | OIDC Registration 1.0 §2（#262） |
        /// | FAPI の登録なら、`CmnEndpoints.FapiRequestObjectSigningAlgs` に在る | FAPI 1.0 Advanced §8.6、FAPI 2.0 Security Profile §5.4.1 |
        ///
        /// **鍵は、登録の RSA 公開鍵・EC 公開鍵と、`jwks_uri` から `kid` で引いた鍵のうち、alg に合うもの**（`JwsFactory.IsSameKeyType`。EC は曲線まで見る）。
        /// **2048 ビットより短い RSA の鍵は使わない**（`CmnEndpoints.VerifyingJwsOf` が Open棟梁 の `JwsFactory.HasAcceptableKeyLength` で見る。RFC 7518 §3.3・§3.5、FAPI 2.0 Security Profile §5.4.1。#477・#491）。
        /// **`jwks_uri` の鍵は、クライアント認証と同じ部品で引く**（`CmnEndpoints.KeysFromJwksUri`。#408。以前は登録の列の鍵だけを見たので、`jwks_uri` で鍵を登録したクライアントの Request Object を検証できなかった）。
        /// **ヘッダの alg と鍵の種類が食い違えば、鍵は決まらない**（RFC 8725 §3.1。アルゴリズムの取り違えを防ぐ）。
        /// **登録の値が壊れていても例外にしない**（#294。`DecodeRegisteredJwk` は空を返す）。
        /// </remarks>
        internal static List<JWS> SelectVerifyingJws(string client_id, string requestObject, out bool algAllowed)
        {
            List<JWS> candidates = new List<JWS>();

            string alg = JwtReader.TryReadAlg(requestObject);

            string registeredAlg = Helper.GetInstance().GetRequestObjectSigningAlg(client_id);
            bool fapi = Helper.GetInstance().IsFapiClient(client_id);

            algAllowed = !string.IsNullOrEmpty(alg)
                && Array.IndexOf(CmnEndpoints.RequestObjectSigningAlgs, alg) >= 0
                && CmnEndpoints.AllowsVerifyingAlg(
                    registeredAlg, CmnEndpoints.RequestObjectSigningAlgs, alg)
                && (!fapi || Array.IndexOf(CmnEndpoints.FapiRequestObjectSigningAlgs, alg) >= 0);

            if (!algAllowed)
            {
                return candidates;
            }

            List<string> keys = new List<string>()
            {
                JwtUtil.DecodeRegisteredJwk(Helper.GetInstance().GetJwkRsaPublickey(client_id)),
                JwtUtil.DecodeRegisteredJwk(Helper.GetInstance().GetJwkECDsaPublickey(client_id))
            };

            //  **`jwks_uri` の鍵も候補にする**（#408。控え・知らない kid の取り直し・行き先の判定は、クライアント認証と同じ）。
            keys.AddRange(CmnEndpoints.KeysFromJwksUri(client_id, requestObject, "request object"));

            foreach (string key in keys)
            {
                //  **鍵の種類と長さの判定は、クライアント認証と同じ部品**（`CmnEndpoints.VerifyingJwsOf`。#477）。
                //    **読めなければ null**（Open棟梁 の JwsFactory は、外から来る値で例外にしない）。
                //    **1 つの鍵は 1 つの alg でだけ使う**（JWK の alg、無ければ登録の `request_object_signing_alg`、それも無ければ既定。RFC 8725 §3.1。#552）。
                JWS jws = CmnEndpoints.VerifyingJwsOf(key, alg,
                    CmnEndpoints.UnlabeledRsaAlgOf(registeredAlg, fapi));

                if (jws != null)
                {
                    candidates.Add(jws);
                }
            }

            // 0 件なら、alg に合う鍵が登録されていない。
            return candidates;
        }

        /// <summary>CIBA の署名した要求の検証鍵を、ヘッダの alg と登録の鍵から選ぶ（#395）</summary>
        /// <param name="client_id">要求を署名したクライアント（要求の iss）</param>
        /// <param name="request">署名した要求（JWS のコンパクト形式）</param>
        /// <returns>検証鍵の候補（**決まらなければ 0 件** ＝ 検証失敗。**呼び出し元は、順に試す**）</returns>
        /// <remarks>
        /// **alg は `CmnEndpoints.CibaRequestSigningAlgs`（PS256・ES256）に在ること**（FAPI-CIBA は FAPI 1.0 Advanced §8.6 に従う）。
        /// **鍵は、登録の RSA 公開鍵（PS256）・EC 公開鍵（ES256）と、`jwks_uri` から `kid` で引いた鍵のうち、alg に合うもの**（RFC 8725 §3.1。`jwks_uri` は #408）。
        /// **以前は登録の EC 公開鍵による ES256 だけ**だった（JWK を受ける版の `RequestObject.VerifyCiba`）。
        /// **Request Object の `request_object_signing_alg` の登録では絞らない**（CIBA の要求は別の登録項目
        /// `backchannel_authentication_request_signing_alg`。MPAS はその登録項目を扱っていない）。
        /// </remarks>
        internal static List<JWS> SelectCibaVerifyingJws(string client_id, string request)
        {
            List<JWS> candidates = new List<JWS>();
            string alg = JwtReader.TryReadAlg(request);

            if (string.IsNullOrEmpty(alg)
                || Array.IndexOf(CmnEndpoints.CibaRequestSigningAlgs, alg) < 0)
            {
                return candidates;
            }

            List<string> keys = new List<string>()
            {
                JwtUtil.DecodeRegisteredJwk(Helper.GetInstance().GetJwkRsaPublickey(client_id)),
                JwtUtil.DecodeRegisteredJwk(Helper.GetInstance().GetJwkECDsaPublickey(client_id))
            };

            //  **`jwks_uri` の鍵も候補にする**（#408）。
            keys.AddRange(CmnEndpoints.KeysFromJwksUri(client_id, request, "CIBA request"));

            foreach (string key in keys)
            {
                //  **JWK に alg の無い RSA の鍵は、PS256 でだけ使う**（CIBA の要求は RS256 を受けない。RFC 8725 §3.1。#552）。
                JWS jws = CmnEndpoints.VerifyingJwsOf(key, alg,
                    CmnEndpoints.UnlabeledRsaAlgOf("", true));

                if (jws != null)
                {
                    candidates.Add(jws);
                }
            }

            // 0 件なら、alg に合う鍵が登録されていない。
            return candidates;
        }

        /// <summary>候補の鍵のどれかで、Request Object を検証する（#408）</summary>
        /// <param name="requestObject">Request Object</param>
        /// <param name="candidates">検証鍵の候補</param>
        /// <param name="clientId">期待する client_id（Request Object の中の client_id と照合する。RFC 9101 §6.3。#529）</param>
        /// <param name="iss">iss</param>
        /// <returns>どれかで検証できれば true</returns>
        /// <remarks>
        /// **中の client_id の照合も、Open棟梁 の部品に行わせる**（期待する client_id を受ける版。OpenTouryo#780。#529）。
        /// **呼び出し側の照合（iss・client_id）は残す**（二重にする。呼び出し側は、断るときの説明を決めている）。
        /// </remarks>
        internal static bool VerifyWithAny(string requestObject, List<JWS> candidates, string clientId, out string iss)
        {
            iss = null;

            if (string.IsNullOrEmpty(clientId))
            {
                // **部品は、空の client_id を ArgumentNullException にする。** 照合する相手が無ければ、検証しない。
                return false;
            }

            foreach (JWS jws in candidates)
            {
                if (RequestObject.Verify(requestObject, CmnServerParams.IssuerId, clientId, out iss, jws))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>候補の鍵のどれかで、CIBA の署名した要求を検証する（#408）</summary>
        /// <param name="request">CIBA の署名した要求</param>
        /// <param name="candidates">検証鍵の候補</param>
        /// <param name="clientId">
        /// 期待する client_id（要求の iss と照合する。CIBA Core §7.1.1。#529）。
        /// **null なら照合しない**（`/ros`。クライアント認証が無く、照合する相手が iss そのものしか無い）
        /// </param>
        /// <param name="iss">iss</param>
        /// <returns>どれかで検証できれば true</returns>
        /// <remarks>
        /// **iss の照合も、Open棟梁 の部品に行わせる**（期待する client_id を受ける版。OpenTouryo#780。#529）。
        /// **呼び出し側の照合（`CmnCibaEndpoint.VerifyCibaRequestIssuer`）は残す**（二重にする）。
        /// </remarks>
        internal static bool VerifyCibaWithAny(string request, List<JWS> candidates, string clientId, out string iss)
        {
            iss = null;

            foreach (JWS jws in candidates)
            {
                bool verified = (clientId == null)
                    ? RequestObject.VerifyCiba(request, CmnServerParams.IssuerId, out iss, jws)
                    : RequestObject.VerifyCiba(request, CmnServerParams.IssuerId, clientId, out iss, jws);

                if (verified)
                {
                    return true;
                }
            }

            return false;
        }

        #endregion

        #region FAPI の時刻のクレーム（#336）

        /// <summary>FAPI の Request Object の寿命の上限（秒）</summary>
        private const long FapiRequestObjectMaxLifetimeSeconds = 60 * 60;

        /// <summary>FAPI の登録なら、exp・nbf が在り、寿命が 60 分以内か（#336）</summary>
        /// <param name="client_id">Request Object を署名したクライアント</param>
        /// <param name="payload">Request Object の payload（署名は確かめた後であること）</param>
        /// <returns>FAPI の登録でないか、満たしていれば true</returns>
        /// <remarks>
        /// **FAPI 1.0 Advanced §5.2.2-13・17、FAPI 2.0 Message Signing §5.3.1-3・4。**
        ///
        /// | クレーム | 確かめること |
        /// |---|---|
        /// | `nbf` | 在り、60 分より前でない |
        /// | `exp` | 在り、`nbf` から 60 分以内 |
        ///
        /// **過ぎていないか**（`exp` が先、`nbf` が後でない）は、Open棟梁 の `RequestObject.Verify` が確かめている（OpenTouryo#653）。
        /// **ここで足すのは、在ることと、寿命の上限**である（Open棟梁 は、在れば確かめるだけ）。
        /// **FAPI でない登録には求めない**（RFC 9101 は `exp`・`nbf` を必須にしていない）。
        /// </remarks>
        private static bool VerifyFapiTimeClaims(string client_id, JObject payload)
        {
            if (!Helper.GetInstance().IsFapiClient(client_id))
            {
                return true;
            }

            //  **読み方は Open棟梁 の `RequestObject.Verify` と同じ**（OpenTouryo#647・#661。#337）。
            //    **数値だけを受ける**（`acceptString: false`。RFC 7519 §2 の NumericDate は JSON の数値）。
            //    **外から来た値でも例外にならない**（読めなければ false）。
            if (!CmnJwtToken.TryReadNumericDate(payload[OAuth2AndOIDCConst.exp], false, out decimal exp)
                || !CmnJwtToken.TryReadNumericDate(payload[OAuth2AndOIDCConst.nbf], false, out decimal nbf))
            {
                return false;
            }

            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            return nbf >= now - CmnRequestObjectEndpoint.FapiRequestObjectMaxLifetimeSeconds
                && exp - nbf <= CmnRequestObjectEndpoint.FapiRequestObjectMaxLifetimeSeconds;
        }

        #endregion

        #region 大きさの上限（#513）

        /// <summary>預ける要求が大きさの上限を超えたときの error_description（#513）</summary>
        public const string RequestTooLarge = "The request is too large.";

        /// <summary>PAR が、大きさの上限で断ったか（#513）</summary>
        /// <param name="err">PushedAuthorizationRequest が返したエラー</param>
        /// <returns>大きさの上限で断ったなら true（呼ぶ側は 413 を返す）</returns>
        /// <remarks>
        /// **RFC 9126 §2.3 は、AS が許す大きさを超えた要求に 413（Payload Too Large）を挙げる。**
        /// **状態コードは error の値から決まる**（`CmnEndpoints.GetErrorStatusCode`。`invalid_request` は 400）ので、
        /// **PAR の口だけ、ここで見分けて 413 にする**（本文は従来どおり JSON の `error`・`error_description`）。
        /// </remarks>
        public static bool IsTooLarge(Dictionary<string, string> err)
        {
            return err != null
                && err.TryGetValue(OAuth2AndOIDCConst.error_description, out string description)
                && description == CmnRequestObjectEndpoint.RequestTooLarge;
        }

        #endregion

        #region RegisterRequestObject

        /// <summary>
        /// Request Object を預かる（`/ros`）（#235）
        /// </summary>
        /// <param name="requestObject">本文に入っていた署名付き JWT</param>
        /// <param name="ret">応答（iss / aud / request_uri / exp）</param>
        /// <returns>預かれたか（false なら 400）</returns>
        /// <remarks>
        /// **両アプリの Controller に同じものが書かれていたので、ここへ移した（#235）。**
        /// **振る舞いは変えていない。** 署名だけを確かめ、**クライアント認証はしない**。
        ///
        /// **この口は RFC 9101（JAR）§5.2.1 が認めている任意機能**
        /// （「認可サーバが、Request Object を POST して request_uri を得る URL を提供してもよい」）。
        /// ただし RFC は中身を規定していないので、**相互運用できる口ではない。**
        /// 新しい RP は `/par`（RFC 9126。クライアント認証とパラメタの検証も行う。#229）を使う。
        ///
        /// CIBA と FAPI2 CC で、署名検証に使う鍵の種類が違う（ES256 / RS256）。
        /// **`client_notification_token` があるかどうかで見分ける**（従来どおり）。
        ///
        /// **応答を組み立てるのは Controller 側**（net48 は HttpResponseMessage、
        /// net10.0 は Created で包む）。ここは中身だけを返す。
        /// </remarks>
        public static bool RegisterRequestObject(string requestObject, out Dictionary<string, object> ret)
        {
            ret = null;

            if (string.IsNullOrEmpty(requestObject))
            {
                return false;
            }

            // 公開鍵取得にissが必要。
            // - issを取り出す。
            //   **JWT でない値を渡されても、例外にしない**（#241）。
            //  **日付の形の文字列を、日付に変えずに読む**（#403。#337 と同じ読み方）。
            //    **以前は Open棟梁 の `JwtReader.TryReadPayload`（既定の読み方）で、預ける中身の日付の形の値（state など）が書き換わっていた。**
            JObject payload = JwtUtil.TryReadPayloadAsIs(requestObject);

            if (payload == null)
            {
                return false;
            }

            string requestObjectString = payload.ToString(Formatting.None);
            // **文字列でない iss で例外にしない**（#294）。
            string iss = JwtUtil.StringClaimOf(payload, OAuth2AndOIDCConst.iss);
            bool result = false;

            if (string.IsNullOrEmpty(iss))
            {
                // iss が無ければ、公開鍵を引けない（#241）。
                return false;
            }

            if (payload.ContainsKey(OAuth2AndOIDCConst.client_notification_token))
            {
                // CIBA

                // - 検証鍵は、ヘッダの alg（PS256・ES256）と登録の鍵で決める（#395。以前は EC の鍵による ES256 だけ）。
                //   **`jwks_uri` の鍵も候補にし、順に試す**（#408）。
                List<JWS> cibaJws = CmnRequestObjectEndpoint.SelectCibaVerifyingJws(iss, requestObject);

                // 署名とクレームの検証
                //   **aud は issuer**（CIBA Core §7.1.1。#336）。必須のクレームと時刻は Open棟梁 が確かめる（OpenTouryo#653）。
                //   **iss と照合する client_id は渡さない**（この口にクライアント認証は無く、相手が iss そのものしか無い。#529）。
                result = CmnRequestObjectEndpoint.VerifyCibaWithAny(requestObject, cibaJws, null, out iss);
            }
            else
            {
                // F-API2 CC

                // **検証鍵は、ヘッダの alg と登録の鍵で決める**（#370。以前は登録の RSA 鍵による RS256 だけ）。
                //   **alg は、扱う一覧・登録 request_object_signing_alg（#262）・FAPI の登録の制限（PS256・ES256）で絞る。**
                //   **CIBA（上の分岐）は対象外**。あちらは ES256 だけを受け（Discovery の広告と同じ）、仕様でも別の登録項目。
                //   **`jwks_uri` の鍵も候補にし、順に試す**（#408）。
                List<JWS> jws = CmnRequestObjectEndpoint.SelectVerifyingJws(iss, requestObject, out bool _);

                if (jws.Count == 0)
                {
                    return false;
                }

                // 署名とクレームの検証（#336）
                //   **aud は issuer だけ**（RFC 9101 §4、FAPI 1.0 Advanced §5.2.2-15、FAPI 2.0 Message Signing §5.3.1-2）。
                //   **以前は署名しか確かめず、期限の過ぎたもの・別の認可サーバ宛てのものも預かっていた。**
                //   必須のクレームと、在る時刻のクレームは Open棟梁 が確かめる（OpenTouryo#653）。
                //   **FAPI の登録は、exp・nbf を必須にし、寿命を 60 分以内に限る**（`VerifyFapiTimeClaims`）。
                //   **中の client_id は、署名したクライアント（iss）と照合する**（RFC 9101 §6.3。部品の版。#529。下の照合も残す）。
                string signer = iss;
                result = CmnRequestObjectEndpoint.VerifyWithAny(requestObject, jws, signer, out iss)
                    && CmnRequestObjectEndpoint.VerifyFapiTimeClaims(iss, payload);
            }

            if (!result)
            {
                return false;
            }

            //  **中の client_id も、署名したクライアント（iss）であること**（RFC 9101 §6.3。F5。#294）。
            //    **以前は署名（iss）だけを確かめ、中の client_id は確かめていなかった**ので、
            //    **自分の鍵で署名した Request Object を、別のクライアントの名義で預けられた**
            //    （`/authorize` は、要求の client_id と Request Object の client_id だけを突き合わせる）。
            //    **PAR（C-41）と同じ扱い** — **無ければ iss で埋める。**
            //    **埋めるのは CIBA の要求だけになった**（#336）。RS256 の Request Object は、
            //    Open棟梁 の `RequestObject.Verify` が client_id を必須にした（OpenTouryo#653）ので、無ければ上で断られる。
            JToken roClientId = payload[OAuth2AndOIDCConst.client_id];

            if (roClientId == null)
            {
                payload[OAuth2AndOIDCConst.client_id] = iss;
                requestObjectString = payload.ToString(Formatting.None);
            }
            else if (roClientId.Type != JTokenType.String || (string)roClientId != iss)
            {
                return false;
            }

            //  **claims は JSON のオブジェクトであること**（OIDC Core 5.5。#294）。
            //    **PAR のフォームと同じ扱い**（以前は `/authorize` で読めずに 500、いまは黙って無視していた）。
            if (!CmnRequestObjectEndpoint.IsClaimsObjectOrAbsent(payload))
            {
                return false;
            }

            //  **認可要求の値（redirect_uri・scope・state・nonce・dpop_jkt など）は文字列であること**（max_age は数値も。#377。PAR と同じ扱い）。
            //    **以前は型を見ずに預かり、`/authorize` が 500 になっていた。**
            if (!CmnRequestObjectEndpoint.AreAuthZParamsWellTyped(payload, out string _))
            {
                return false;
            }

            //  **経路の印**（#346）。**/ros は、署名を確かめた Request Object だけを預かる**（PAR ではない）。
            CmnRequestObjectEndpoint.MarkOrigin(payload, false, true);
            requestObjectString = payload.ToString(Formatting.None);

            //  **1 件の大きさの上限**（#513）。**ストアの方言によらず、同じ要求を同じに扱う**
            //    （以前は Oracle・PostgreSQL だけ、列の幅の 2000 文字を超えると 500 になっていた）。
            if (!RequestObjectProvider.IsWithinMaxLength(requestObjectString))
            {
                return false;
            }

            //  **160 ビットの暗号論的な乱数**（RFC 9126 §2.2・RFC 6749 §10.10。以前は Guid 1 つ分の 122 ビット。#541）
            string urn = RandomToken.Create();

            // RequestObjectの登録
            RequestObjectProvider.Create(urn, requestObjectString);

            // 従来と同じ並びで入れる（**JSON の項目の順序は、RP に対する取り決めではない**。
            //   差分を読みやすくするためだけ）。`exp` は**数値**で返す（文字列にしない）。
            ret = new Dictionary<string, object>()
            {
                { OAuth2AndOIDCConst.iss, CmnServerParams.IssuerId },
                { OAuth2AndOIDCConst.aud, iss },
                { OAuth2AndOIDCConst.request_uri, OAuth2AndOIDCConst.UrnRequestUriBase + urn },
                // **有効期限を返す**（#188。以前は空文字だった）。
                //   NumericDate（RFC 7519 2章）＝ 秒。**数値で返す**（文字列にしない）。
                { OAuth2AndOIDCConst.exp, DateTimeOffset.Now.Add(
                    Config.RequestObjectExpireTimeSpanFromSeconds).ToUnixTimeSeconds() },
            };

            return true;
        }

        #endregion

        #region PushedAuthorizationRequest（PAR）

        /// <summary>秘密を持たないクライアントの PAR の証明を、預ける要求の PKCE から決める（#507）</summary>
        /// <param name="codeChallenge">code_challenge</param>
        /// <param name="codeChallengeMethod">code_challenge_method</param>
        /// <returns>`PkceS256`・`PkcePlain`。PKCE が無ければ `None`</returns>
        /// <remarks>
        /// **`code_challenge_method` が無ければ plain**（RFC 7636 §4.3）。**S256・plain 以外の値は、前の `ValidateAuthZReqParam` が断っている。**
        /// </remarks>
        private static ClientModePolicy.Proof PkceProofOf(string codeChallenge, string codeChallengeMethod)
        {
            if (string.IsNullOrEmpty(codeChallenge))
            {
                return ClientModePolicy.Proof.None;
            }

            return (codeChallengeMethod == OAuth2AndOIDCConst.PKCE_S256)
                ? ClientModePolicy.Proof.PkceS256
                : ClientModePolicy.Proof.PkcePlain;
        }

        /// <summary>
        /// PAR（RFC 9126）: 認可要求を先に預かり、request_uri を払い出す（#229）
        /// </summary>
        /// <param name="client_id">client_id（フォーム）</param>
        /// <param name="client_secret">client_secret（フォーム。Basic 認証のときは呼び出し元が取り出す）</param>
        /// <param name="assertion">client_assertion（private_key_jwt）</param>
        /// <param name="x509">クライアント証明書（mTLS）</param>
        /// <param name="parameters">フォームのパラメタ（request を含むことがある）</param>
        /// <param name="dPoPProof">`DPoP` ヘッダの値（**無ければ空**。RFC 9449 §10.1。#365）</param>
        /// <param name="ret">応答（request_uri / expires_in。**expires_in は JSON の数値**。RFC 9126 §2.2。#353）</param>
        /// <param name="err">エラー</param>
        /// <returns>成否</returns>
        /// <remarks>
        /// **独自の /ros との違いは、クライアント認証と、要求の検証、応答の形。**
        ///
        /// | | /ros（独自。後方互換で残す） | ここ（RFC 9126） |
        /// |---|---|---|
        /// | 認証 | Request Object の署名だけ | **トークン エンドポイントと同じクライアント認証**（§2） |
        /// | 本文 | 署名付き JWT を生で | **フォーム**（request に JAR を入れてもよい） |
        /// | 応答 | iss / aud / request_uri / exp | **request_uri / expires_in**（§2.2） |
        ///
        /// 有効期限と使い切りは、#188 で入れた RequestObjectProvider の仕組みをそのまま使う。
        ///
        /// **`DPoP` ヘッダが在れば、その鍵に認可コードを縛る**（RFC 9449 §10.1。#365）。
        /// **以前はヘッダを見ておらず、`dpop_jkt` を送った場合だけ縛っていた**（#311 の段階 4）。
        /// **2 つの縛り方は、どちらも受けなければならない**（§10.1 の MUST）。
        /// </remarks>
        public static bool PushedAuthorizationRequest(
            string client_id, string client_secret, string assertion, X509Certificate2 x509,
            NameValueCollection parameters, string dPoPProof,
            out Dictionary<string, object> ret, out Dictionary<string, string> err)
        {
            ret = null;
            err = new Dictionary<string, string>();

            #region DPoP の証明の下見（記録しない。#472）

            //  **クライアント認証は `client_assertion` を使い切る**（OIDC Core 1.0 §9。#472）ので、
            //    **`use_dpop_nonce` などで断るなら、その前に断る**（RFC 9449 §8 のやり直しで、同じ `client_assertion` を送れるように）。
            //    **記録（使い回しの判定）は、ほかの確かめをすべて通った後の `BindDPoPProof`**（#365。断る要求で証明を使い済みにしない）。
            if (!string.IsNullOrEmpty(dPoPProof)
                && !CmnDPoP.PreVerify(dPoPProof, "POST", CmnDPoP.ParEndpointUri, CmnDPoP.PurposeAs,
                    out string dPoPError, out string dPoPErrDescription))
            {
                err.Add(OAuth2AndOIDCConst.error, dPoPError);
                err.Add(OAuth2AndOIDCConst.error_description, dPoPErrDescription);
                return false;
            }

            #endregion

            #region クライアント認証

            bool authned = false;

            //  **何で認証したか（証明）を控える**（#503）。**登録種別が、その証明を許すかを、下の「登録種別と証明」で見る。**
            ClientModePolicy.Proof proof = ClientModePolicy.Proof.None;

            //  **秘密を持たないクライアント（SPA・ネイティブ アプリ）は、`client_id` だけで受ける**（#507）。
            //    **RFC 9126 §2 は、PAR の口のクライアント認証を、トークン エンドポイントと同じ規則（RFC 6749 §2.3）に従わせる。**
            //    **トークン エンドポイントは、資格情報を持たないクライアントの認可コードを PKCE だけで引き換える**ので、ここも認証を求めない。
            //    **以前は `invalid_client`（401）で断っていた**ので、Discovery の PAR の口を既定で使うライブラリ（Duende.IdentityModel.OidcClient など）が、
            //    秘密を持たないクライアントでサインインできなかった。
            //    **判定は refresh_token のグラント・`/revoke` と同じ `IsPublicClientRequest`**（#506・#508）。**提示された証明書は使わない**（認証で確かめていない。#346）。
            //    **証明は、預ける要求の PKCE で決め、下の「登録種別と証明」でトークン エンドポイントと同じ表に突き合わせる**（`PkceProofOf`）。
            bool publicClient = CmnEndpoints.IsPublicClientRequest(client_id, client_secret, assertion, x509);

            if (publicClient)
            {
                authned = true;
                x509 = null;
            }
            else if (!string.IsNullOrEmpty(assertion))
            {
                // private_key_jwt
                //  **aud は issuer だけ**（RFC 10070 §5 が、RFC 9126 §2 の PAR の口の URL・トークン エンドポイントの URL を外した。#398）。
                //    **以前は、この口の URL も受けていた**（#371）。
                authned = CmnEndpoints.ClientAuthentication(
                    assertion, out client_id, ref x509, out proof);
            }
            else
            {
                // client_secret（basic / post）または mTLS
                authned = CmnEndpoints.ClientAuthentication(
                    client_id, client_secret, ref x509, out proof);
            }

            if (!authned)
            {
                // RFC 9126 §2.3 : クライアント認証の失敗は invalid_client（401）
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                return false;
            }

            #endregion

            #region 預かる中身を決める（request（JAR）か、フォームのパラメタか）

            // **request_uri は受け付けない**（RFC 9126 §2.1）。
            if (!string.IsNullOrEmpty(parameters[OAuth2AndOIDCConst.request_uri]))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                err.Add(OAuth2AndOIDCConst.error_description, "request_uri is not allowed here.");
                return false;
            }

            JObject payload = null;
            string request = parameters["request"];

            if (!string.IsNullOrEmpty(request))
            {
                // **署名付き Request Object（JAR）。** /ros と同じく、ヘッダの alg と登録の鍵で検証する（#370）。
                //   **alg は、扱う一覧・登録 request_object_signing_alg（#262）・FAPI の登録の制限（PS256・ES256）で絞る。**
                //   **`jwks_uri` の鍵も候補にし、順に試す**（#408）。
                List<JWS> jws = CmnRequestObjectEndpoint.SelectVerifyingJws(client_id, request, out bool algAllowed);

                if (!algAllowed)
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description,
                        "The request object is not signed with an allowed alg "
                        + "(the registered request_object_signing_alg, or PS256 / ES256 for FAPI clients).");
                    return false;
                }

                if (jws.Count == 0)
                {
                    // **alg に合う鍵が登録されていない**（RS256・PS256 は RSA、ES256 は EC の鍵）。
                    //   **2048 ビットより短い RSA の鍵は、登録されていないのと同じ**（#477）。
                    //   **鍵の alg（JWK の alg、無ければ登録・既定の alg）と違う alg も同じ**（RFC 8725 §3.1。#552）。
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                    err.Add(OAuth2AndOIDCConst.error_description,
                        "This client has no registered key usable for the request object with this alg "
                        + "(each key is used with one alg, and RSA keys must be 2048 bits or larger).");
                    return false;
                }

                //  **iss・中の client_id の照合を、署名の検証の前にも行う**（#529）。
                //    **署名の検証（部品の版）も中の client_id を照合する**（RFC 9101 §6.3。OpenTouryo#780）ので、
                //    **先に部品で断られると、説明が「not verified」に変わる。** 下の照合（署名の検証の後）と同じ説明で、先に断る。
                //    **値は署名を確かめる前のもの**だが、断る向きにしか使わない（通すかは、署名の検証と下の照合で決める）。
                JObject unverified = JwtUtil.TryReadPayloadAsIs(request);

                if (unverified != null)
                {
                    if (JwtUtil.StringClaimOf(unverified, OAuth2AndOIDCConst.iss) != client_id)
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                        err.Add(OAuth2AndOIDCConst.error_description, "The request object was not issued by this client.");
                        return false;
                    }

                    JToken unverifiedClientId = unverified[OAuth2AndOIDCConst.client_id];

                    if (unverifiedClientId != null
                        && (unverifiedClientId.Type != JTokenType.String || (string)unverifiedClientId != client_id))
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                        err.Add(OAuth2AndOIDCConst.error_description, "The client_id in the request object does not match the authenticated client.");
                        return false;
                    }
                }

                //  **aud は issuer だけ**（RFC 9101 §4 / FAPI。#336。`RegisterRequestObject` と同じ）。
                //  **中の client_id は、認証したクライアントと照合する**（部品の版。#529）。
                if (!CmnRequestObjectEndpoint.VerifyWithAny(request, jws, client_id, out string iss))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description, "The request object is not verified.");
                    return false;
                }

                if (iss != client_id)
                {
                    // **認証したクライアントと、要求の中の iss が食い違う。**
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description, "The request object was not issued by this client.");
                    return false;
                }

                //  **日付の形の文字列を、日付に変えずに読む**（#403）。**以前は既定の読み方で、日付の形の state などが `Date` になり、
                //    預けた中身と `/authorize` の応答で書式が変わっていた**（`2026-11-18T10:00:00Z` → `11/18/2026 10:00:00`）。
                //  **payload は UTF-8 で読む**（JWT の Claims Set は UTF-8。RFC 7519 §7.1・§7.2。#404）。
                //    **以前は us-ascii で文字列にしていた**ので、生の UTF-8 の ASCII でない文字（日本語の state など）が「?」に変わっていた（`/ros` は UTF-8）。
                payload = JwtUtil.TryReadPayloadAsIs(request);

                if (payload == null)
                {
                    // **上の `RequestObject.Verify` が通ったので、通常は来ない**（JSON のオブジェクトでない）。
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description, "The request object is not a JSON object.");
                    return false;
                }

                //  **中の client_id も、認証したクライアントであること**（RFC 9126 §3 / RFC 9101 §6.3。C-41。#294）。
                //    **以前は iss だけを照合し、検証と保存は中の client_id で行っていた**ので、
                //    **別のクライアントの名義で、預けた要求を作れた。**
                //    **無ければ、認証したクライアントで埋める**（フォームの経路と同じ）。
                //    **ただし今は、無いものは上の `RequestObject.Verify` で断られる**（client_id を必須にした。OpenTouryo#653。#336）。
                JToken roClientId = payload[OAuth2AndOIDCConst.client_id];

                if (roClientId == null)
                {
                    payload[OAuth2AndOIDCConst.client_id] = client_id;
                }
                else if (roClientId.Type != JTokenType.String || (string)roClientId != client_id)
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description, "The client_id in the request object does not match the authenticated client.");
                    return false;
                }

                //  **Request Object の中にも request_uri を置かせない**（RFC 9126 §2.1 の MUST NOT。Request Object で預ける形（§3）も PAR の要求である。#380）。
                //    **フォームの request_uri は上で断っている。** 以前は、読んだ後の payload を見ていなかった。
                //    **値によらず、在れば断る**（null・空文字も）。
                if (payload.ContainsKey(OAuth2AndOIDCConst.request_uri))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description, "The request object must not contain request_uri.");
                    return false;
                }

                //  **claims は JSON のオブジェクトであること**（OIDC Core 5.5。#294。フォームの経路と同じ）
                if (!CmnRequestObjectEndpoint.IsClaimsObjectOrAbsent(payload))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description, "The claims in the request object must be a JSON object.");
                    return false;
                }

                //  **認可要求の値（redirect_uri・scope・state・nonce・dpop_jkt など）は文字列であること**（max_age は数値も。#377）。
                //    **以前は型を見ずに預かり、nonce などは下の `(string)` の読みで PAR そのものが、state などはその request_uri で `/authorize` が 500 になっていた。**
                if (!CmnRequestObjectEndpoint.AreAuthZParamsWellTyped(payload, out string notString))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description,
                        "The " + notString + " in the request object must be a string"
                        + (notString == OAuth2AndOIDCConst.max_age ? " or an integer." : "."));
                    return false;
                }

                //  **FAPI の登録は、exp・nbf を必須にし、寿命を 60 分以内に限る**（#336。`RegisterRequestObject` と同じ）。
                //    **フォームのパラメタ（下）には求めない**（FAPI 2.0 Security Profile は JAR を求めない。求めるのは Message Signing）。
                if (!CmnRequestObjectEndpoint.VerifyFapiTimeClaims(client_id, payload))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request_object); // RFC 9101 §7
                    err.Add(OAuth2AndOIDCConst.error_description,
                        "The request object of a FAPI client must have exp and nbf, and live no longer than 60 minutes.");
                    return false;
                }
            }
            else
            {
                // **フォームのパラメタ。** 認可エンドポイントに送るはずの値を、そのまま預かる。
                payload = new JObject();

                foreach (string key in parameters.AllKeys)
                {
                    if (string.IsNullOrEmpty(key)) continue;

                    switch (key)
                    {
                        // クライアント認証の値は預からない（#238 で assertion も対象にした）
                        case OAuth2AndOIDCConst.client_secret:
                        case OAuth2AndOIDCConst.client_assertion:
                        case OAuth2AndOIDCConst.client_assertion_type:
                        case OAuth2AndOIDCConst.assertion:
                            break;

                        case OAuth2AndOIDCConst.claims:
                            //  **claims は JSON のオブジェクトとして預ける**（OIDC Core 5.5。#294）。
                            //    **以前は文字列のまま預けていた**ので、**/authorize で `(JObject)` の変換に失敗して 500 になった。**
                            //    **Request Object（JAR）では、もともとオブジェクトで入る。**
                            JObject parClaims = null;
                            try
                            {
                                parClaims = JsonConvert.DeserializeObject(parameters[key] ?? "") as JObject;
                            }
                            catch (JsonException)
                            {
                                parClaims = null;
                            }

                            if (parClaims == null)
                            {
                                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                                err.Add(OAuth2AndOIDCConst.error_description, "The claims parameter must be a JSON object.");
                                return false;
                            }

                            payload[key] = parClaims;
                            break;

                        default:
                            payload[key] = parameters[key];
                            break;
                    }
                }

                // **認証したクライアントの client_id を使う**（フォームの値は上書きする）。
                payload[OAuth2AndOIDCConst.client_id] = client_id;
            }

            #endregion

            #region 認可エンドポイントと同じ検証（RFC 9126 §2.1）

            // **`response_type` は `ref` で渡す**（#267。正規化した値が返る）。
            //   **預けた Request Object は、/authorize でもう一度読む**ので、
            //   **ここで正規化した値を payload に書き戻しておく**（並びを揃える）。
            string parResponseType = (string)payload[OAuth2AndOIDCConst.response_type];

            //  **PAR そのもので預けるので `pushed` は true。** **`request`（JAR）なら署名付き。**
            //    **署名付きを必須にした登録・配備では、フォームのパラメタだけの PAR を `invalid_request` で断る**
            //    （RFC 9126 §2.3。#346）。
            bool signedRequestObject = !string.IsNullOrEmpty(request);

            if (!CmnEndpoints.ValidateAuthZReqParam(
                (string)payload[OAuth2AndOIDCConst.client_id],
                (string)payload[OAuth2AndOIDCConst.redirect_uri],
                ref parResponseType,
                (string)payload[OAuth2AndOIDCConst.scope] ?? "",
                (string)payload[OAuth2AndOIDCConst.nonce],
                out string _, out string error, out string errorDescription,
                (string)payload[OAuth2AndOIDCConst.code_challenge] ?? "",
                (string)payload[OAuth2AndOIDCConst.code_challenge_method] ?? "",
                (string)payload[OAuth2AndOIDCConst.response_mode] ?? "",
                (string)payload[OAuth2AndOIDCConst.prompt] ?? "",
                true, signedRequestObject))
            {
                err.Add(OAuth2AndOIDCConst.error, error);
                err.Add(OAuth2AndOIDCConst.error_description, errorDescription);
                return false;
            }

            payload[OAuth2AndOIDCConst.response_type] = parResponseType;

            #endregion

            #region 登録種別と証明（#503）

            //  **登録種別が、この経路（response_type）で、このクライアント認証の証明を許すか**（`ClientModePolicy`。トークン エンドポイントと同じ表）。
            //    **FAPI の登録は、クライアント認証を MTLS か private_key_jwt に限る**（FAPI 1.0 Advanced §5.2.2 の 14。FAPI 2.0 も同じ）。
            //    **以前は証明を捨てていた**ので、方法を明示していない fapi1・fapi2 の登録が、`client_secret` で要求を預けられた
            //    （トークン エンドポイントは同じ認証を断るので、トークンは出なかった）。
            //    **PAR の口に当てる根拠は RFC 9126 §2・§2.1 の手順 1**（トークン エンドポイントと同じ方法・規則でクライアントを認証する）。
            //    **その経路を使えない登録種別は、上の `ValidateAuthZReqParam` が断っている**（`MayUse`）。ここは使える種別の、証明だけを見る。
            //    **経路は預ける要求の `response_type` で決まるので、要求の確かめ（Request Object・`ValidateAuthZReqParam`）の後に置く。**
            //    そのため、許されない認証で送った要求の不備（`nonce`・`redirect_uri` の欠け）は、先に `invalid_request` で返る。
            //    **送られた `client_assertion` は、クライアント認証で使い切った後**（#472。許されない認証の方法は、送り直しで通るものではない）。
            //    エラーは RFC 6749 §5.2 の `unauthorized_client`（RFC 9126 §2.3 は、トークン エンドポイントのエラーの応答に従う）。
            //  **秘密を持たないクライアントの証明は、預ける要求の PKCE**（#507）。**トークン エンドポイントで引き換えるときと同じ証明**になる。
            //    **認可コードの経路では、PKCE の無い要求は、証明が `None` のまま表に当たらず、`unauthorized_client` で断る**（引き換えられない code を預けない）。
            //    **Implicit・Hybrid の行は証明を問わない（`Any`。normal）**ので、認可エンドポイントと同じく、PKCE が無くても預かる。
            if (publicClient)
            {
                proof = CmnRequestObjectEndpoint.PkceProofOf(
                    (string)payload[OAuth2AndOIDCConst.code_challenge],
                    (string)payload[OAuth2AndOIDCConst.code_challenge_method]);
            }

            ClientModePolicy.Flow parFlow = CmnEndpoints.GetFlowOfResponseType(parResponseType);
            string parClientMode = Helper.GetInstance().GetClientMode(client_id);

            if (ClientModePolicy.MayUse(parClientMode, parFlow)
                && ClientModePolicy.TryParse(parClientMode, out OAuth2AndOIDCEnum.ClientMode parMode)
                && !ClientModePolicy.IsAllowed(parMode, parFlow, proof))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);
                err.Add(OAuth2AndOIDCConst.error_description, "This client authentication is not allowed for this flow.");
                return false;
            }

            #endregion

            #region DPoP の証明（RFC 9449 §10.1。#365）

            //  **ほかの検証をすべて通った後で見る** — **断る要求で、証明の `jti` を使い済みにしない**
            //    （**`CmnDPoP.Verify` は、通った証明を台帳に記録する**）。
            if (!CmnRequestObjectEndpoint.BindDPoPProof(dPoPProof, payload, err))
            {
                return false;
            }

            #endregion

            #region 預かる

            //  **経路の印**（#346）。**フォームの値で同じ名前を入れてきても、ここで上書きする。**
            CmnRequestObjectEndpoint.MarkOrigin(payload, true, signedRequestObject);

            string deposit = payload.ToString(Formatting.None);

            //  **1 件の大きさの上限**（#513）。**ストアの方言によらず、同じ要求を同じに扱う**
            //    （以前は Oracle・PostgreSQL だけ、列の幅の 2000 文字を超えると 500 になっていた）。
            if (!RequestObjectProvider.IsWithinMaxLength(deposit))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                err.Add(OAuth2AndOIDCConst.error_description, CmnRequestObjectEndpoint.RequestTooLarge);
                return false;
            }

            //  **160 ビットの暗号論的な乱数**（RFC 9126 §2.2・RFC 6749 §10.10。以前は Guid 1 つ分の 122 ビット。#541）
            string urn = RandomToken.Create();

            RequestObjectProvider.Create(urn, deposit);

            //  **expires_in は JSON の数値**（RFC 9126 §2.2。#353。以前は文字列だった）。
            ret = new Dictionary<string, object>()
            {
                { OAuth2AndOIDCConst.request_uri, OAuth2AndOIDCConst.UrnRequestUriBase + urn },
                { OAuth2AndOIDCConst.expires_in, (int)Config.RequestObjectExpireTimeSpanFromSeconds.TotalSeconds }
            };

            return true;

            #endregion
        }

        /// <summary>PAR の `DPoP` ヘッダを確かめ、その鍵の指紋を `dpop_jkt` として預ける（#365）</summary>
        /// <param name="dPoPProof">`DPoP` ヘッダの値（無ければ空）</param>
        /// <param name="payload">預ける中身（**`dpop_jkt` を書き込む**）</param>
        /// <param name="err">エラーを入れる辞書</param>
        /// <returns>続けてよければ true</returns>
        /// <remarks>
        /// RFC 9449 §10.1 :
        ///
        /// | 来たもの | 振る舞い |
        /// |---|---|
        /// | **ヘッダ無し** | **何もしない**（`dpop_jkt` が在れば、これまでどおりそれで縛る。#311 の段階 4） |
        /// | **ヘッダが通らない** | **`invalid_dpop_proof`**（nonce が要るなら `use_dpop_nonce`。`/token` と同じ。§5・§8） |
        /// | **ヘッダが通り、`dpop_jkt` が違う** | **`invalid_request`**（**証明は正しく、要求が食い違っている**。§10.1 は断ることだけを求め、エラー コードを決めていない） |
        /// | **ヘッダが通り、`dpop_jkt` が無いか同じ** | **指紋を `dpop_jkt` として預ける**（**コードがその鍵に縛られる**） |
        ///
        /// **縛りの実体は、預けた中身の `dpop_jkt`**（`AuthorizationCodeProvider` が読む）なので、
        /// **ここで書き込めば、`/token` 側は変えずに済む。**
        /// **`htu` は設定から作る**（`CmnDPoP.ParEndpointUri`。**要求の `Host` を信じない**）。
        /// </remarks>
        private static bool BindDPoPProof(
            string dPoPProof, JObject payload, Dictionary<string, string> err)
        {
            if (string.IsNullOrEmpty(dPoPProof))
            {
                return true;
            }

            if (!CmnDPoP.Verify(dPoPProof, "POST", CmnDPoP.ParEndpointUri, CmnDPoP.PurposeAs,
                out string jkt, out string error, out string errDescription))
            {
                //  **`use_dpop_nonce` なら、各アプリの `OAuth2Error` が `DPoP-Nonce` を付ける**（§8）。
                err.Add(OAuth2AndOIDCConst.error, error);
                err.Add(OAuth2AndOIDCConst.error_description, errDescription);
                return false;
            }

            //  **`dpop_jkt` も来ていたら、指紋と一致すること**（§10.1 の MUST）。
            //    **文字列でない値も「一致しない」として断る**（外から来る値である）。
            JToken requested = payload[OAuth2AndOIDCConst.dpop_jkt];

            if (requested != null
                && (requested.Type != JTokenType.String
                    || !string.Equals((string)requested, jkt, StringComparison.Ordinal)))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                err.Add(OAuth2AndOIDCConst.error_description,
                    "The dpop_jkt does not match the key of the DPoP proof.");
                return false;
            }

            payload[OAuth2AndOIDCConst.dpop_jkt] = jkt;

            return true;
        }

        #endregion

        #endregion
    }
}