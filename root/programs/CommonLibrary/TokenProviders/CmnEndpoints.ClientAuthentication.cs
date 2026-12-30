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
//* クラス日本語名  ：CmnEndpoints（ライブラリ）の クライアント認証
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/29  玄人 幸道         新規（CmnEndpoints.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         Basic の照合で失敗を数えない。JWT Bearer の alg の一覧を足し、using を整理した（#294）
//*  2026/10/29  玄人 幸道         none（パブリック）を受け、PKCE だけで引き換えられる登録を絞る。assertion の aud に issuer を受け、秘密を定数時間で比べる（#294）
//*  2026/10/30  玄人 幸道         デバイス認可のクライアント認証で client_assertion（private_key_jwt）も受ける（#294）
//*  2026/10/30  玄人 幸道         使われなくなった DeviceAuthZClientAuthentication（引数 3 つの版）を消した（#294）
//*  2026/10/31  玄人 幸道         登録の有無は HasClient で見る（client_name の無い構成ファイルのクライアントも。#294）
//*  2026/10/31  玄人 幸道         TokenEndpointAuthMethodNone の値は Const から取る（#294）
//*  2026/11/01  玄人 幸道         登録された鍵・JWT のクレームの読み出しを Util/Sts/JwtUtil から呼ぶ（#321）
//*  2026/11/01  玄人 幸道         AllowsVerifyingAlg を internal にした（Extensions/Sts の CmnRequestObjectEndpoint が使う。#321）
//*  2026/11/01  玄人 幸道         fapi2 のクライアント認証では、assertion の aud を issuer に限った（#323）
//*  2026/11/05  玄人 幸道         Basic が復号前の値で通ったら、client_id を OPERATION に記録する（Open棟梁 4.0 への備え。#320）
//*  2026/11/06  玄人 幸道         assertion の検証を、期待する iss・aud を渡す版の JwtAssertion.Verify にした。クライアント認証では sub が iss と一致することを確かめる（OpenTouryo#654。#336）
//*  2026/11/06  玄人 幸道         TryVerifyAssertion の catch と、alg の一覧のコメントを、Open棟梁 の現状（OpenTouryo#654・#664）に合わせた（#337）
//*  2026/11/08  玄人 幸道         tls_client_auth の登録で、証明書が届かない・Subject が合わないときの理由を OPERATION に残す（#345）
//*  2026/11/12  玄人 幸道         jwks_uri の控えに無い kid なら、その場で取り直して短く待つ（下限は RemoteJwkSetStore.GetJwkAsync に従う。#363）
//*  2026/11/13  玄人 幸道         資格情報で認証したかを返す（IsConfidentialProof・Device AuthZ の confidential。refresh_token を DPoP の鍵に縛るか。#367）
//*  2026/11/13  玄人 幸道         client_assertion_type の無い client_assertion を受けない GetClientAssertion を足した（RFC 7521 §4.2。Open棟梁 の回避。#368）
//*  2026/11/13  玄人 幸道         Request Object で受ける alg に PS256・ES256 を足し、FAPI の登録の alg（FapiRequestObjectSigningAlgs）を足した（#370）
//*  2026/11/14  玄人 幸道         client_assertion の aud に、受けた口（PAR・CIBA）の URL も受ける版を足した（RFC 9126 §2・CIBA Core 1.0 §7.1。#371）
//*  2026/11/15  玄人 幸道         client_assertion の検証鍵を、ヘッダの alg と登録の鍵から作る（JWS を受ける JwtAssertion.Verify）。PS256 を受け、FAPI の登録は RS256 を断る（FAPI 1.0 Advanced §8.6。OpenTouryo#664。#395）
//*  2026/11/15  玄人 幸道         FAPI の登録の判定を Helper.IsFapiProfileClient にまとめた（#384）
//*  2026/11/17  玄人 幸道         配列の aud を断る根拠を RFC 10070 §4 に書き換えた。振る舞いは変えていない（#397）
//*  2026/11/17  玄人 幸道         クライアント認証の assertion の aud を issuer だけにした（CIBA の口・CIBA のトークン要求を除く）。JWT Bearer グラントの aud は分けた（RFC 10070 §4・§5。#398）
//*  2026/11/18  玄人 幸道         jwks_uri を取りに行く前に、行き先のアドレスを判定するようにした（#376）
//*  2026/11/19  玄人 幸道         jwks_uri の鍵の引き方を KeysFromJwksUri に切り出し、Request Object・CIBA の要求の検証でも使うようにした（振る舞いは変えていない。#408）
//*  2026/11/19  玄人 幸道         jwks_uri の取得の失敗のログに、何の JWS かを書くようにした（#408。別モデルのレビューの指摘）
//*  2026/11/19  玄人 幸道         JWT Bearer グラントの検証鍵の候補（JwtBearerVerifyingJws）と、候補を順に試す検証（TryVerifyJwtBearerAssertion）を足し、受ける alg を client_assertion とそろえた（#410）
//*  2026/11/20  玄人 幸道         GetClientAssertion（#368 の回避）を外した。Open棟梁 の OAuth2AndOIDCSpec.GetClientAssertion が型を必須にした（OpenTouryo#688。#412）
//*  2026/11/20  玄人 幸道         jwks_uri の取り直し（GetJwkAsync・RefillInBackground）を、専用の HttpClient（OutboundUrlPolicy.HttpClient）で行うようにした（OpenTouryo#718。#405）
//*  2026/12/03  玄人 幸道         自前の FixedTimeEquals を外し、Open棟梁 の FixedTimeComparer で比べるようにした（結果は同じ。OpenTouryo#735。#459）
//*  2026/12/06  玄人 幸道         2048 ビットより短い RSA の鍵を、クライアントの JWT の検証に使わないようにした（HasAcceptableKeyLength。RFC 7518 §3.3・§3.5。#477）
//*  2026/12/07  玄人 幸道         client_assertion を 1 回だけ使わせる（iss と jti の組を exp まで記録する。jti の無いものは断る。OIDC Core 1.0 §9。#472）
//*  2026/12/07  玄人 幸道         鍵の長さの判定（HasAcceptableKeyLength・MinRsaKeyBits・BitLength）を外し、Open棟梁 の JwsFactory.HasAcceptableKeyLength を使うようにした（数え方は同じ。OpenTouryo#749・#754。#491）
//*  2026/12/09  玄人 幸道         /revoke・/introspect で、クライアント認証の証明を登録種別と突き合わせる CheckProofOnTokenManagement を足した（FAPI 1.0 Advanced §5.2.2 の 14。#504）
//*  2026/12/09  玄人 幸道         秘密を持たないクライアントが client_id だけで refresh_token を使えるかを決める IsPublicClientForRefresh を足した（RFC 6749 §6。#506）
//*  2026/12/09  玄人 幸道         公開クライアントの要求かの判定（IsPublicClientRequest）を足した（refresh_token のグラントと /revoke が使う。#508）
//*  2026/12/09  玄人 幸道         IsPublicClientRequest を PAR の口でも使うことを、コメントに書いた（#507）
//*  2026/12/15  玄人 幸道         JWT Bearer グラントの assertion を、jti が在れば client_assertion と同じ記録で 1 回だけ使わせる TryUseJwtBearerAssertionOnce を足した（RFC 8725 §2.8。#550）
//*  2026/12/15  玄人 幸道         client_assertion の iss が文字列でないときに例外にせず、invalid_client で断るようにした（#551）
//*  2026/12/15  玄人 幸道         1 つの鍵を 1 つの alg でだけ使うようにした（JWK の alg、無ければ登録の alg、それも無ければ既定。IsTheKeyAlg・UnlabeledRsaAlgOf。RFC 8725 §3.1。#552）
//*  2026/12/17  玄人 幸道         秘密を持たない（身元を確かめられない）クライアントかを返す IsClientWithoutCredentials を足した（#555）
//*  2026/12/19  玄人 幸道         使った client_assertion と JWT Bearer の assertion の記録を、表 ClientAssertion から汎用の表 UsedOnce（名前の空間 jwt-assertion）へ移した（#587）
//*  2026/12/30  玄人 幸道         client_assertion・JWT Bearer の assertion の寿命を 60 分までにした（IsWithinAssertionLifetime。RFC 7523 §3。#626）
//*  2026/12/30  玄人 幸道         IsPublicClientForRefresh の説明を、refresh_token の経路を device の登録にも開いた形に合わせた（#634）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.FastReflection;
using Touryo.Infrastructure.Public.Security.Jwt;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>CmnEndpoints（クライアント認証）</summary>
    public partial class CmnEndpoints
    {
        #region Common

        #region Public

        #region　ClientAuthentication

        /// <summary>クライアント認証（送られてきた資格情報の種類を問わない）</summary>
        /// <param name="client_id">client_id（client_secret / mTLS のとき）</param>
        /// <param name="client_secret">client_secret</param>
        /// <param name="clientAssertion">client_assertion（private_key_jwt）</param>
        /// <param name="x509">クライアント証明書（mTLS）</param>
        /// <param name="authnedClientId">認証できたクライアントの client_id</param>
        /// <param name="proof">何を証明したか</param>
        /// <returns>認証できたか</returns>
        /// <remarks>
        /// **どの方式で来ても、ここで受ける**（#239）。
        /// 以前は `client_secret` / mTLS の版と、アサーションの版が別々で、
        /// **認可コード グラントだけがアサーションを受けていた。**
        /// `refresh_token` や `/revoke` では `private_key_jwt` が通らなかった。
        ///
        /// **アサーションのときは `client_id` をアサーションの `iss` から得る**
        /// （RFC 7523 §3 : `iss` はクライアントの識別子）。
        /// 認証の後で client_id を使う処理（トークンとの紐付け、失効）は、**こちらを使うこと。**
        ///
        /// **要否は決めない。** コンフィデンシャルかどうかは呼び出し側が判断する
        /// （RFC 6749 §3.2.1。パブリック クライアントは認証しない）。
        /// この関数は「**何を証明したか**」を返すだけで、
        /// その証明で通す登録種別は `ClientModePolicy` の表が決める（#224）。
        /// </remarks>
        public static bool ClientAuthentication(
            string client_id, string client_secret, string clientAssertion,
            ref X509Certificate2 x509, out string authnedClientId, out ClientModePolicy.Proof proof)
        {
            return CmnEndpoints.ClientAuthentication(
                client_id, client_secret, clientAssertion, null,
                ref x509, out authnedClientId, out proof);
        }

        /// <summary>クライアント認証（送られてきた資格情報の種類を問わない。受けた口の URL を渡す版。#398）</summary>
        /// <param name="client_id">client_id（client_secret / mTLS のとき）</param>
        /// <param name="client_secret">client_secret</param>
        /// <param name="clientAssertion">client_assertion（private_key_jwt）</param>
        /// <param name="endpointUrl">受けた口の URL（client_assertion の aud の例外を決める。`ClientAssertionAudiences`）</param>
        /// <param name="x509">クライアント証明書（mTLS）</param>
        /// <param name="authnedClientId">認証できたクライアントの client_id</param>
        /// <param name="proof">何を証明したか</param>
        /// <returns>認証できたか</returns>
        /// <remarks>
        /// **CIBA のトークン要求（`/token` の CIBA のグラント）だけが、トークン エンドポイントの URL を渡す**（#398）。
        /// </remarks>
        public static bool ClientAuthentication(
            string client_id, string client_secret, string clientAssertion, string endpointUrl,
            ref X509Certificate2 x509, out string authnedClientId, out ClientModePolicy.Proof proof)
        {
            if (!string.IsNullOrEmpty(clientAssertion))
            {
                // private_key_jwt（client_id はアサーションから得る）
                return CmnEndpoints.ClientAuthentication(
                    clientAssertion, endpointUrl, out authnedClientId, ref x509, out proof);
            }

            authnedClientId = client_id;

            // client_secret（basic / post）または mTLS
            return CmnEndpoints.ClientAuthentication(
                client_id, client_secret, ref x509, out proof);
        }

        #region client_id & (client_secret or x509)

        /// <summary>ClientAuthentication</summary>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="proof">何を証明したか（client_secret か mTLS か）</param>
        /// <returns>bool</returns>
        /// <remarks>
        /// **以前は水準（permittedLevel）を返していた**（client_secret なら normal、x509 なら fapi2）。
        /// いまは何を証明したかを返し、通す登録種別は ClientModePolicy の表で決める（#224）。
        /// </remarks>
        public static bool ClientAuthentication(string client_id, string client_secret,
            ref X509Certificate2 x509, out ClientModePolicy.Proof proof)
        {
            proof = ClientModePolicy.Proof.None;

            //  **続けて失敗しているクライアントは、断る**（#305 の段階 2）。
            //    **断っている間は、正しい資格情報でも通さない** — それがロックアウトである。
            //    **応答は従来と同じ `invalid_client`**（**断っていることを教えない**）。
            //
            //  **鍵は「クライアント ＋ 送信元」**（#305 の段階 4）。
            //    **断るのは、失敗を重ねた送信元だけ**である。
            string failureKey = AuthFailureProvider.ClientKey(client_id);

            if (AuthFailureProvider.IsLockedOut(failureKey))
            {
                Logging.MyOperationTrace(string.Format(
                    "The client authentication of {0} was refused. (too many failures)", client_id));

                return false;
            }

            // client_id & client_secret
            if (!string.IsNullOrEmpty(client_id))
            {
                if (!string.IsNullOrEmpty(client_secret))
                {
                    // *.config or Saml2OAuth2Dataテーブルを参照して、
                    // クライアント認証（client_secret）を行なう。
                    string registeredSecret = Helper.GetInstance().GetClientSecret(client_id);

                    //  **登録が空なら通さない**（#305 の段階 4。**空と空の一致を作らない**）。
                    //  **登録された方法でなければ通さない**（#307 の段階 3）。
                    //    **明示が無ければ、秘密ベースの 2 つを暗黙に許す。**
                    if (!string.IsNullOrEmpty(registeredSecret)
                        && Touryo.Infrastructure.Public.Security.FixedTimeComparer.AreEqual(client_secret, registeredSecret) // 定数時間の比較（OpenTouryo#735。#459）
                        && CmnEndpoints.AllowsAuthMethod(
                            client_id, ClientModePolicy.Proof.ClientSecret))
                    {
                        proof = ClientModePolicy.Proof.ClientSecret;
                        x509 = null; // client_secretがあった場合、x509を無効化

                        //  **成功したら、数えた分は消す**（連続した失敗だけを数える）。
                        AuthFailureProvider.Clear(failureKey);

                        return true;
                    }
                }
                else if (x509 != null)
                {
                    // *.config or Saml2OAuth2Dataテーブルを参照して、
                    // クライアント認証（X509Certificate2）を行なう。
                    string registeredDn = Helper.GetInstance().GetTlsClientAuthSubjectDn(client_id);

                    //  **登録が空なら通さない**（#305 の段階 4）。
                    //    **以前は、登録の無い `client_id` に Subject が空の証明書を出すと、
                    //    空と空が一致して通った**（`/revoke` / `/introspect` は
                    //    この後の登録種別の判定を通らないので、そこで落ちない）。
                    //  **登録された方法でなければ通さない**（#307 の段階 3）。
                    //    **`tls_client_auth` の明示が要る** — **DN を登録しただけでは通らない。**
                    if (!string.IsNullOrEmpty(registeredDn)
                        && x509.Subject == registeredDn
                        && CmnEndpoints.AllowsAuthMethod(
                            client_id, ClientModePolicy.Proof.Mtls))
                    {
                        proof = ClientModePolicy.Proof.Mtls;

                        AuthFailureProvider.Clear(failureKey);

                        return true;
                    }

                    //  **Subject が合わない理由を、運用のログに残す**（#345）。
                    //    **証明書は届いているのに通らない**ので、残さないと配備側で原因が分からない
                    //    （構成ファイルが古い証明書を指したままで、これに当たった）。
                    //    **Subject の値は書かない**（どちらが正しいかは、配備側が証明書と登録を見て決める）。
                    if (!string.IsNullOrEmpty(registeredDn) && x509.Subject != registeredDn)
                    {
                        Logging.MyOperationTrace(string.Format(
                            "The client authentication of {0} was refused. "
                            + "(the subject of the client certificate does not match the registered tls_client_auth_subject_dn)",
                            client_id));
                    }
                }
                else if (Helper.GetInstance().GetTokenEndpointAuthMethod(client_id)
                    == OAuth2AndOIDCEnum.AuthMethods.tls_client_auth.ToStringByEmit())
                {
                    //  **tls_client_auth の登録なのに、クライアント証明書が届いていない**（#345）。
                    //    **サイトが証明書を求めていない**（IIS Express の既定の sslFlags="None" など）と、
                    //    クライアントが添えても届かない。**応答は従来どおり invalid_client**（理由は返さない）。
                    Logging.MyOperationTrace(string.Format(
                        "The client authentication of {0} was refused. "
                        + "(the registered token_endpoint_auth_method is \"tls_client_auth\", but no client certificate was presented. "
                        + "Check that the site requests client certificates.)",
                        client_id));
                }
            }

            //  **失敗を 1 回数える**（#305 の段階 2）。
            //    **`client_id` が空のときは数えない**（鍵にならない）。
            //
            //  **登録されていない `client_id` では数えない**（#305 の段階 4）。
            //    **要求の `client_id` をそのまま鍵にして行を作ると、
            //    誰でも `AuthFailure` 表を好きなだけ太らせられる。**
            //    **登録の有無は `HasClient` で見る**（#294。`DeviceAuthZClientAuthentication` と同じ見方）。
            //    **以前は `GetClientName` が空でないかで見ていた**ので、
            //    **client_name の無い構成ファイルのクライアントは、数えられなかった。**
            if (!string.IsNullOrEmpty(client_id)
                && Helper.GetInstance().HasClient(client_id))
            {
                AuthFailureProvider.Record(failureKey);
            }

            return false;
        }

        /// <summary>ClientAuthentication（互換の入口）</summary>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="permittedLevel">OAuth2AndOIDCEnum.ClientMode</param>
        /// <returns>bool</returns>
        /// <remarks>
        /// **水準を返す以前の形を、呼び出し元のために残してある**（両アプリの revoke / introspect）。
        /// そこでは水準を使っていない。**新しく使うときは、証明を返す版を使うこと**（#224）。
        /// </remarks>
        public static bool ClientAuthentication(string client_id, string client_secret,
            ref X509Certificate2 x509, out OAuth2AndOIDCEnum.ClientMode permittedLevel)
        {
            bool authned = CmnEndpoints.ClientAuthentication(
                client_id, client_secret, ref x509, out ClientModePolicy.Proof proof);

            permittedLevel = (proof == ClientModePolicy.Proof.Mtls)
                ? OAuth2AndOIDCEnum.ClientMode.fapi2 : OAuth2AndOIDCEnum.ClientMode.normal;

            return authned;
        }

        #endregion

        #region Device AuthZ

        /// <summary>
        /// Device AuthZ グラントを、このクライアントに許すか（登録種別で判定する）
        /// </summary>
        /// <param name="client_id">string</param>
        /// <returns>許すなら true</returns>
        /// <remarks>
        /// **許すのは normal と device の登録だけ。**
        /// fapi1 / fapi2 / fapi_ciba の登録は、より強いクライアント認証
        /// （PKCE / private_key_jwt / mTLS など）を求めている。
        /// このグラントは client_secret だけで通るので、**使わせると、登録で求めた強さを満たさずに
        /// トークンが出てしまう。**
        ///
        /// ※ 他のグラントは CheckClientMode で登録種別を見ているが、このグラントには判定が無かった。
        ///    段階 1 で ClientModePolicy の表に取り込んだ（#224）。
        /// </remarks>
        public static bool IsDeviceAuthZAllowed(string client_id)
        {
            // **登録で許されたグラントか**（RFC 7591 §2 の `grant_types`。#307 の段階 1）。
            //   **利用者に user_code を打ち込ませる前に断る**（登録が無ければ絞らない）。
            if (!CmnEndpoints.CheckClientGrantType(client_id, ClientModePolicy.Flow.DeviceAuthZ))
            {
                return false;
            }

            // 表の「Device AuthZ → normal / device」の行で判定する（#224 の段階 1）。
            //   この行は証明を問わないので、MayUse で足りる。既知でない登録値は拒否（段階 2）。
            return ClientModePolicy.MayUse(
                Helper.GetInstance().GetClientMode(client_id), ClientModePolicy.Flow.DeviceAuthZ);
        }

        /// <summary>Device AuthZのクライアント認証（認証したかを返さない版。Controller の口が使う）</summary>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="clientAssertion">client_assertion（private_key_jwt。無ければ空）</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="authnedClientId">認証できたクライアントの client_id</param>
        /// <returns>bool</returns>
        public static bool DeviceAuthZClientAuthentication(
            string client_id, string client_secret, string clientAssertion,
            ref X509Certificate2 x509, out string authnedClientId)
        {
            return CmnEndpoints.DeviceAuthZClientAuthentication(
                client_id, client_secret, clientAssertion, ref x509, out authnedClientId, out bool _);
        }

        /// <summary>Device AuthZのクライアント認証（`client_assertion` も受ける。#294）</summary>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="clientAssertion">client_assertion（private_key_jwt。無ければ空）</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="authnedClientId">認証できたクライアントの client_id</param>
        /// <param name="confidential">資格情報で認証したか（公開クライアントとして client_id だけを確かめたなら false。#367）</param>
        /// <returns>bool</returns>
        /// <remarks>
        /// RFC 8628
        /// - 3.1 : デバイス認可要求で、クライアントを識別する。
        /// - 3.4 : トークン要求で、コンフィデンシャル クライアントは認証する。
        /// パブリック クライアント（client_secret未登録）は、client_idの確認だけを行う。
        ///
        /// **`client_assertion` が在れば、他の口と同じく `private_key_jwt` で認証する**（#294）。
        /// **client_id はアサーションの `iss` から得る**（RFC 7523 §3）。
        /// **フォームの client_id も送られていれば、食い違いを断る。**
        /// **以前は読んでおらず、`private_key_jwt` で登録したクライアントはデバイス フローを使えなかった**
        /// （動的登録は、その組み合わせを登録の時点で断っていた）。
        /// </remarks>
        public static bool DeviceAuthZClientAuthentication(
            string client_id, string client_secret, string clientAssertion,
            ref X509Certificate2 x509, out string authnedClientId, out bool confidential)
        {
            authnedClientId = client_id;
            confidential = false;

            if (!string.IsNullOrEmpty(clientAssertion))
            {
                if (!CmnEndpoints.ClientAuthentication(
                    "", "", clientAssertion, ref x509, out authnedClientId, out ClientModePolicy.Proof _))
                {
                    return false;
                }

                confidential = true;

                return string.IsNullOrEmpty(client_id)
                    || string.Equals(client_id, authnedClientId, StringComparison.Ordinal);
            }

            // client_idは必須
            if (string.IsNullOrEmpty(client_id)) return false;

            // 未登録のclient_idは拒否
            //   **`HasClient` で見る**（#294。以前は `GetClientName` が空でないかで、
            //   **client_name の無い構成ファイルのクライアントが、未登録として断られた**）。
            if (!Helper.GetInstance().HasClient(client_id)) return false;

            //  **`token_endpoint_auth_method` が `none` なら、パブリック クライアント**（RFC 7591 §2。#294）。
            //    **秘密を持っていても使えない**（`AllowsAuthMethod` が断る）ので、client_id の確認だけにする。
            if (CmnEndpoints.IsRegisteredAsPublic(client_id)) return true;

            // コンフィデンシャル クライアントは認証必須
            // - client_secretを登録済み
            // - tls_client_auth_subject_dnを登録済み（mTLSのみのクライアント）
            // - **公開鍵を登録済み**（private_key_jwt のみのクライアント）（#307 の段階 3）
            // - x509を提示してきた
            //
            //  **鍵の登録を数えていなかった**（#307 の段階 3 で閉じた）。
            //    **秘密も DN も無く、鍵だけを登録したクライアント**は、
            //    **ここで「パブリック クライアント」とみなされ、`client_id` の確認だけで通っていた。**
            //    **`IsDeviceAuthZAllowed` のコメントが警戒しているのと同じこと**が、
            //    **逆向き（強い方法を登録した側）で起きていた。**
            //
            //  **`client_assertion` で来た要求は、上で認証を済ませている**（#294）。
            //    **ここに来るのは、秘密・証明書で来た要求か、何も送らなかった要求**である。
            //    **鍵だけのクライアントが何も送らなければ、ここで認証に失敗して断られる** — **出さない側に転ぶ。**
            //  **`jwks_uri` を登録したクライアントも、コンフィデンシャルである**（#309 の段階 1）。
            //    **数えないと、鍵を URL で登録したクライアントが
            //    「パブリック」とみなされ、`client_id` の確認だけで通ってしまう**
            //    （**列の鍵を数えていなかった #307 の段階 3 と、同じ形の穴**）。
            if (!string.IsNullOrEmpty(Helper.GetInstance().GetClientSecret(client_id))
                || !string.IsNullOrEmpty(Helper.GetInstance().GetTlsClientAuthSubjectDn(client_id))
                || !string.IsNullOrEmpty(Helper.GetInstance().GetJwkRsaPublickey(client_id))
                || !string.IsNullOrEmpty(Helper.GetInstance().GetJwkECDsaPublickey(client_id))
                || !string.IsNullOrEmpty(Helper.GetInstance().GetJwksUri(client_id))
                || x509 != null)
            {
                confidential = true;

                return CmnEndpoints.ClientAuthentication(
                    client_id, client_secret, ref x509,
                    out ClientModePolicy.Proof _);
            }

            // パブリック クライアントは、client_idの確認のみ
            return true;
        }

        #endregion

        #region assertion

        /// <summary>
        /// `jwks_uri` から引いた鍵を、何本まで試すか（**`kid` の無い JWS のとき**）。
        /// </summary>
        /// <remarks>
        /// **`kid` が在れば 1 本に決まる**（RFC 7515 §4.1.4 は任意なので、無いこともある）。
        /// **無いときは在る鍵を順に試す**ことになるので、**上限を置く** —
        /// **鍵を何十本も並べた JWK Set を出す相手に、検証を何十回もさせられないため。**
        /// </remarks>
        private const int MaxJwksFromUri = 4;

        /// <summary>`jwks_uri` を取り直すとき、要求の中で待つ上限（#363）</summary>
        /// <remarks>
        /// **知らない `kid` を見たら、その場で取り直す**（OIDC Core 1.0 §10.1.1 の準用。#363）。
        /// **待つのは、この上限まで**（相手が遅いときに、要求のスレッドを長く塞がないため）。
        /// 間に合わなければ、取り直しは背景で続き、この 1 本は断る（以前の振る舞い）。
        /// </remarks>
        private static readonly TimeSpan JwksUriRefetchWait = TimeSpan.FromSeconds(3);

        /// <summary>要求の中で待っている取得の URL（#363）</summary>
        /// <remarks>
        /// **同じ URL で待つのは、同時に 1 本まで**（取得が終わるまで、待つ側が諦めた後も残す）。
        /// **相手の `jwks_uri` が遅いと、取得が終わるまで Open棟梁 の下限（取得時刻）が進まない**ので、
        /// これが無いと、その間に来た知らない `kid` の要求が、**それぞれ取得を起こして 3 秒ずつ塞がる**
        /// （遅い `jwks_uri` を登録すれば、要求のスレッドを枯らせる）。
        /// **キャッシュの下限は Open棟梁 に任せ**、ここは「同期で待つ」ことで生まれる塞がりだけを抑える。
        /// </remarks>
        private static readonly HashSet<string> _jwksUriWaiting = new HashSet<string>();

        /// <summary>`_jwksUriWaiting` のロック</summary>
        private static readonly object _jwksUriWaitingLock = new object();

        /// <summary>`jwks_uri` から `kid` の鍵を、取り直してでも引き、上限まで待つ（#363）</summary>
        /// <param name="jwksUri">jwks_uri</param>
        /// <param name="kid">JWS のヘッダの kid（**空なら引かない**）</param>
        /// <param name="purpose">ログに書く、何の JWS か（#408。鍵は出さない）</param>
        /// <returns>JWK（JSON の文字列。引けなければ 0 件）</returns>
        /// <remarks>
        /// **取り直すかどうか（下限）は `RemoteJwkSetStore.GetJwkAsync` が決める**（Open棟梁。取得時刻から 1 分。`MinRefetchInterval`）。
        /// **キャッシュの制御は Open棟梁 の 1 か所に置き、こちらは「同期の鎖の中で、上限まで待つ」ことだけを持つ。**
        ///
        /// **クライアント認証は同期の鎖**なので、**取得を `.Result` で待つと net48 で止まる**（#309）。
        /// **同期コンテキストの無いスレッド（`Task.Run`）で取らせ、その Task を上限まで待つ** —
        /// 継続は要求のスレッドへ戻らない（`RemoteJwkSetStore` の取得は `ConfigureAwait(false)`）ので、待っても塞がらない。
        ///
        /// **`kid` の無い JWS では呼ばない**（`GetJwkAsync` は `kid` で引く。§10.1.1 も「unfamiliar kid」を見たときの取り直し）。
        /// その場合は、以前どおりキャッシュの鍵を順に試し、無ければ背景で補充して断る。
        ///
        /// **取得は専用の HttpClient（`OutboundUrlPolicy.HttpClient`）で行う**（#405。OpenTouryo#718 の、呼び出しごとに渡す版）。
        /// **ID 連携の上流の `jwks_uri`（`IdFederationJwks`）は、共有の HttpClient のまま**である。
        /// </remarks>
        private static string[] WaitForJwkFromUri(string jwksUri, string kid, string purpose)
        {
            if (string.IsNullOrEmpty(kid))
            {
                return new string[0];
            }

            //  **同じ URL で待っている取得が在れば、待たない**（この 1 本は、以前どおり断る）。
            lock (CmnEndpoints._jwksUriWaitingLock)
            {
                if (!CmnEndpoints._jwksUriWaiting.Add(jwksUri))
                {
                    return new string[0];
                }
            }

            Task<JObject> fetch = null;

            try
            {
                //  **専用の HttpClient で取りに行く**（#405。リダイレクトを追わず、net10.0 版は接続の時点のアドレスも判定する）。
                //    **作れなければ、Task の失敗として扱う**（共有の HttpClient には倒さない）。
                fetch = Task.Run(() => RemoteJwkSetStore.GetJwkAsync(
                    jwksUri, kid, MultiPurposeAuthSite.Extensions.Sts.OutboundUrlPolicy.HttpClient));

                //  **印は、取得が終わったときに消す**（待つ側が上限で諦めても、取得中は残す）。
                //    **失敗で終わったら、理由を残す**（上限を過ぎた後の失敗は、待つ側からは見えないため。鍵は出さない）。
                fetch.ContinueWith(t =>
                {
                    if (t.IsFaulted)
                    {
                        Logging.MyOperationTrace(string.Format(
                            "Fetching the jwks_uri for the {0} failed. ({1})",
                            purpose, t.Exception?.GetBaseException().GetType().Name));
                    }

                    lock (CmnEndpoints._jwksUriWaitingLock)
                    {
                        CmnEndpoints._jwksUriWaiting.Remove(jwksUri);
                    }
                }, TaskScheduler.Default);

                if (fetch.Wait(CmnEndpoints.JwksUriRefetchWait) && fetch.Result != null)
                {
                    return new string[] { fetch.Result.ToString() };
                }
            }
            catch (Exception)
            {
                //  **取得の失敗は「間に合わない」と同じ扱い**（この 1 本は断る）。
                //  **取得を始められなかった（`Task.Run` が投げた）なら、ここで印を消す**（消す継続が無いため）。
                if (fetch == null)
                {
                    lock (CmnEndpoints._jwksUriWaitingLock)
                    {
                        CmnEndpoints._jwksUriWaiting.Remove(jwksUri);
                    }
                }
            }

            return new string[0];
        }

        /// <summary>登録の `jwks_uri` から、JWS のヘッダの `kid` の鍵を引く（#309・#363・#376・#408）</summary>
        /// <param name="client_id">JWS を署名したクライアント</param>
        /// <param name="jws">JWS（コンパクト形式。ヘッダの `kid` で引く）</param>
        /// <param name="purpose">ログに書く、何の JWS か（鍵は出さない）</param>
        /// <returns>JWK（JSON の文字列。**`jwks_uri` が登録されていない・引けなければ 0 件**）</returns>
        /// <remarks>
        /// **クライアント認証（`client_assertion`）・Request Object・CIBA の署名した要求で、同じ引き方にする**（#408。以前はクライアント認証だけが `jwks_uri` を見た）。
        ///
        /// - **同期の経路から呼ばれる**ので、**控えを読む**（`RemoteJwkSetStore.PickJwksFromCache`。取りに行って待つと net48 で止まる。#309）
        /// - **知らない `kid` なら、その場で取り直して、上限まで待つ**（`WaitForJwkFromUri`。OIDC Core 1.0 §10.1.1 の準用。#363）
        /// - **控えに無く、取りに行くときだけ、行き先のアドレスを判定する**（#376。登録の後で名前解決の結果が変わっていれば、鍵が無いのと同じ扱い）
        /// - **取りに行くのは専用の HttpClient**（`OutboundUrlPolicy.HttpClient`。#405）。リダイレクトを追わず、net10.0 版は接続の時点のアドレスも判定する
        /// - **間に合わなければ、背景で取り直して、この 1 本は断る**（理由はログに残す。#253）
        /// </remarks>
        internal static string[] KeysFromJwksUri(string client_id, string jws, string purpose)
        {
            string jwksUri = string.IsNullOrEmpty(client_id) ? null : Helper.GetInstance().GetJwksUri(client_id);

            if (string.IsNullOrEmpty(jwksUri))
            {
                return new string[0];
            }

            string kid = JwtReader.TryReadKid(jws);

            string[] fromUri = RemoteJwkSetStore.PickJwksFromCache(
                jwksUri, kid, CmnEndpoints.MaxJwksFromUri).Select(jwk => jwk.ToString()).ToArray();

            bool fetchable = fromUri.Length != 0 || MultiPurposeAuthSite.Extensions.Sts.OutboundUrlPolicy.IsAllowed(jwksUri);

            if (fromUri.Length == 0 && fetchable)
            {
                fromUri = CmnEndpoints.WaitForJwkFromUri(jwksUri, kid, purpose);
            }

            if (fromUri.Length == 0 && fetchable)
            {
                //  **背景の取り直しも、専用の HttpClient で行う**（#405）。
                //    **作れなければ取りに行かない**（共有の HttpClient には倒さない。要求は、鍵が無いとして断る）。
                try
                {
                    RemoteJwkSetStore.RefillInBackground(
                        jwksUri, MultiPurposeAuthSite.Extensions.Sts.OutboundUrlPolicy.HttpClient);
                }
                catch (Exception ex)
                {
                    Logging.MyOperationTrace(string.Format(
                        "Refilling the jwks_uri for the {0} could not start. ({1})", purpose, ex.GetType().Name));
                }

                Logging.MyOperationTrace(string.Format(
                    "The key of the {0} was not in the jwks_uri cache. ({1})", purpose, client_id));
            }

            return fromUri;
        }

        /// <summary>ClientAuthentication</summary>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="proof">何を証明したか（成功なら private_key_jwt）</param>
        /// <returns>bool</returns>
        /// <remarks>
        /// **aud は issuer だけ**（RFC 10070 §4。#398）。
        /// **CIBA の流れだけは、口の URL を渡す版を使う**（`ClientAssertionAudiences`。#371・#398）。
        /// </remarks>
        public static bool ClientAuthentication(string assertion, out string client_id,
            ref X509Certificate2 x509, out ClientModePolicy.Proof proof)
        {
            return CmnEndpoints.ClientAuthentication(
                assertion, null, out client_id, ref x509, out proof);
        }

        /// <summary>ClientAuthentication（受けた口の URL も aud として受ける。#371）</summary>
        /// <param name="assertion">client_assertion</param>
        /// <param name="endpointUrl">
        /// 要求を受けた口の URL（**CIBA の口・CIBA のトークン要求のときだけ使う**。ほかの口の URL・null・空は無視する。#398）
        /// </param>
        /// <param name="client_id">認証できたクライアントの client_id（assertion の iss）</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="proof">何を証明したか（成功なら private_key_jwt）</param>
        /// <returns>bool</returns>
        /// <remarks>
        /// **クライアント認証の aud は issuer だけ**（RFC 10070 §4・§5。#398）。**CIBA の流れだけが例外**（`ClientAssertionAudiences`）。
        ///
        /// | 口 | 仕様 | 受ける aud |
        /// |---|---|---|
        /// | `/ciba_authz` | **CIBA Core 1.0 §7.1**（MUST。RFC 10070 は CIBA を更新していない） | issuer・トークン エンドポイントの URL・**CIBA の口の URL** |
        /// | `/token` の CIBA のグラント | CIBA の流れは以前のまま（RFC 10070 は CIBA を直接の対象にしていない） | issuer・トークン エンドポイントの URL |
        /// | ほかの口（`/token` のほかのグラント・`/par`・`/revoke` など） | **RFC 10070 §4・§5** | **issuer だけ** |
        ///
        /// **以前は、どの口でもトークン エンドポイントの URL を受け、PAR の口では PAR の URL も受けていた**（RFC 9126 §2 の旧い規定。#371。RFC 10070 §5 が外した）。
        /// **以前は、クライアント認証の JWT の `jti` を使用済みとして記録していなかった**ので、
        /// **すべての口で全部の URL を受けると、ある口に宛てたアサーションを、期限内なら別の口でも使えてしまった。**
        /// **今は 1 回だけ使わせる**（`TryUseClientAssertionOnce`。OIDC Core 1.0 §9。#472）。
        /// **fapi2 の登録は、口によらず issuer だけ**（FAPI 2.0 Security Profile §5.3.2.1。#323）。
        /// </remarks>
        public static bool ClientAuthentication(string assertion, string endpointUrl, out string client_id,
            ref X509Certificate2 x509, out ClientModePolicy.Proof proof)
        {
            if (!string.IsNullOrEmpty(assertion))
            {
                // assertionがあった場合、x509を無効化
                x509 = null;

                // **JWT でない値・iss の無い JWT・未登録のクライアントで、例外にしない**（#241）。
                //   ここは /token・/par・/ciba_authz・/revoke・/introspect の全てから通る（#238 / #239）。
                //   **iss が文字列でない（オブジェクト・配列）JWT でも、例外にしない**（#551）。
                //   **以前は `(string)` で変えて例外になり、500 だった**（数値は文字列に変わり、登録の無い iss として断られていた）。
                //   **文字列でなければ空にして、ほかの読めない JWT と同じく `invalid_client` で断る**（RFC 6749 §5.2）。
                JObject payload = JwtReader.TryReadPayload(assertion);
                string assertionIss = JwtUtil.StringClaimOf(payload, OAuth2AndOIDCConst.iss);

                // pubKey
                //
                // **登録された公開鍵を、RSA → ECDSA の順に試す**（#129 の段階 2）。
                //   **以前は jwk_rsa_publickey しか渡しておらず、RS256 しか通らなかった。**
                //
                // **鍵は、ヘッダの alg を受けてよいと決めてから、その alg に合う種類の鍵だけを使う**（#395）。
                //   **alg は、受ける一覧（`TokenEndpointAuthSigningAlgs`）・登録 `token_endpoint_auth_signing_alg`（#262）・
                //   FAPI の登録の制限（PS256・ES256）で絞る**（`AllowsClientAssertionAlg`）。
                //   **ヘッダの alg と鍵の種類が食い違えば、その鍵は使わない**（`VerifyingJwsOf`。RFC 8725 §3.1。C-8 と同じ轍を踏まない）。
                //   **以前は JWK を受ける版の `JwtAssertion.Verify` を使い、`kty` で RS256 か ES256 に決めていた**ので、PS256 を受けられなかった。
                string[] pubKeys = string.IsNullOrEmpty(assertionIss)
                    ? new string[0]
                    : new string[]
                    {
                        JwtUtil.DecodeRegisteredJwk(
                            Helper.GetInstance().GetJwkRsaPublickey(assertionIss)),
                        JwtUtil.DecodeRegisteredJwk(
                            Helper.GetInstance().GetJwkECDsaPublickey(assertionIss))
                    };

                //  **`jwks_uri` が登録されているなら、その URL から引いた鍵も試す**（#309 の段階 1）。
                //
                //  **ここは同期の経路**（`/token` / `/par` / `/ciba_authz` /
                //    `/revoke` / `/introspect` の全部から `static bool` で呼ばれる）なので、
                //    **キャッシュを読むだけ**にする。**取りに行って待つと net48 で止まる**
                //    （**継続が同期コンテキストへ戻れない**。#309 の起票）。
                //
                //  **知らない `kid` なら、その場で取り直して、上限まで待つ**（#363。OIDC Core 1.0 §10.1.1 の準用
                //    「The verifier knows to go back to the jwks_uri location to re-retrieve the keys when it sees an unfamiliar kid value.」）。
                //    **以前は、背景で取り直して、この 1 本は断っていた**（#309 の段階 1 の決め (C)(1)）ので、
                //    **鍵を入れ替えた RP の、入れ替えの後の最初の 1 本が 401 になった**（適合性テストの `oidcc-refresh-token-rp-key-rotation`）。
                //    **取り直すかどうか（下限）は Open棟梁 の `GetJwkAsync` が決める。** 下限の内側・間に合わない・`kid` が無いときは、
                //    以前どおり背景で取り直して、この 1 本は断る（決め (C)(1)）。
                //    **理由はログに残す**（#253 の方針。**鍵は出さない**）。
                if (!string.IsNullOrEmpty(assertionIss))
                {
                    //  **引き方は、Request Object・CIBA の要求の検証と同じ部品**（`KeysFromJwksUri`。#408）。
                    pubKeys = pubKeys.Concat(
                        CmnEndpoints.KeysFromJwksUri(assertionIss, assertion, "client assertion")).ToArray();
                }

                // **登録 token_endpoint_auth_signing_alg で絞る**（#262）。
                //   **登録が無ければ、従来どおり両方を試す**（下位互換）。
                //   **登録が在れば、その alg でなければ通さない**
                //   （鍵を両方登録したクライアントを、片方に絞れるようにするため）。
                //   **既知でない値が登録されていれば拒否する**（#224 と同じ方針）。
                string assertionAlg = JwtReader.TryReadAlg(assertion);

                if (!CmnEndpoints.AllowsClientAssertionAlg(assertionIss, assertionAlg))
                {
                    proof = ClientModePolicy.Proof.None;
                    client_id = "";
                    return false;
                }

                //  **1 つの鍵は 1 つの alg でだけ使う**（RFC 8725 §3.1。#552）。
                //    **JWK に alg が無い RSA の鍵は、登録の `token_endpoint_auth_signing_alg`、無ければ既定（FAPI は PS256、ほかは RS256）の alg でだけ使う。**
                string unlabeledRsaAlg = CmnEndpoints.UnlabeledRsaAlgOf(
                    Helper.GetInstance().GetTokenEndpointAuthSigningAlg(assertionIss),
                    Helper.GetInstance().IsFapiProfileClient(assertionIss));

                foreach (string pubKey in pubKeys)
                {
                    //  **その alg に合う種類の鍵だけを使う**（#395。合わなければ、登録されていないのと同じ）。
                    JWS jws = CmnEndpoints.VerifyingJwsOf(pubKey, assertionAlg, unlabeledRsaAlg);

                    if (jws == null)
                    {
                        continue;
                    }

                    // 署名検証 ≒ クライアント認証
                    //  **sub は iss（client_id）と一致すること**（RFC 7523 §3 の 2 の B、OIDC Core §9。#336）。
                    //    Open棟梁 の `JwtAssertion.Verify` は sub が在ることだけを見る（OpenTouryo#654）ので、ここで照合する。
                    if (CmnEndpoints.TryVerifyAssertion(assertion, jws, assertionIss, endpointUrl, out string sub)
                        && sub == assertionIss)
                    {
                        string iss = assertionIss;

                        // aud 検証
                        //
                        //  **登録された方法でなければ通さない**（#307 の段階 3）。
                        //    **`private_key_jwt` の明示が要る** — **鍵を登録しただけでは通らない。**
                        //    **`client_id` はアサーションの `iss`**（RFC 7523 §3）なので、それで引く。
                        //  **aud は、この IdP の issuer だけ**（RFC 10070 §4・§5。#398）。
                        //    **fapi2 の登録は、口によらず issuer だけ**（FAPI 2.0 Security Profile §5.3.2.1。#323）。
                        //    **CIBA の流れだけは例外**（`/ciba_authz` は CIBA Core 1.0 §7.1。CIBA のトークン要求も以前のまま。`ClientAssertionAudiences`。#371・#398）。
                        if (CmnEndpoints.IsClientAssertionAudience(payload, iss, endpointUrl)
                            && CmnEndpoints.AllowsAuthMethod(
                                iss, ClientModePolicy.Proof.PrivateKeyJwt))
                        {
                            //  **1 回だけ使わせる**（OIDC Core 1.0 §9 の MUST。#472）。
                            //    **確かめ終えてから記録する**（壊れた JWT で `jti` を焼かせない）。
                            //    **以前は記録しておらず、同じ JWT で `exp` まで何度でも認証できた**（#294 で RFC 7523 §3 の MAY として見送っていた）。
                            if (!CmnEndpoints.TryUseClientAssertionOnce(assertion, iss))
                            {
                                break;
                            }

                            proof = ClientModePolicy.Proof.PrivateKeyJwt;
                            client_id = iss;
                            return true;
                        }
                    }
                }
            }

            proof = ClientModePolicy.Proof.None;
            client_id = "";
            return false;
        }

        #endregion

        #endregion

        #endregion

        #region クライアント認証の補助（AuthZ(N)Endpoint の region から移した。#294）

        #region Basic の資格情報（#237）

        /// <summary>
        /// Authorization ヘッダ（Basic）から資格情報を取り出す（#237）
        /// </summary>
        /// <param name="authHeader">Authorization ヘッダの値</param>
        /// <param name="client_id">client_id</param>
        /// <param name="client_secret">client_secret</param>
        /// <returns>Basic の資格情報があったか</returns>
        /// <remarks>
        /// **RFC 6749 §2.3.1 は、`client_id` と `client_secret` を
        /// `application/x-www-form-urlencoded` で符号化してから Base64 にする**ことを求めている。
        /// 以前は復号しておらず、**仕様に従うクライアントは、記号を含む秘密だと認証できなかった**
        /// （`+` `/` `=` `%` `:` など）。
        /// **Open棟梁 は最初の `:` で分ける**（RFC 7617 §2。OpenTouryo#643）。
        ///
        /// **復号後と復号前の両方を受ける。**
        /// 復号後で認証できなければ、復号前の値を返す（**符号化しないクライアントを壊さない**）。
        /// Open棟梁 の既存のクライアントは符号化しない（OpenTouryo #592 で送り側も符号化するようになったが、
        /// 配備済みのものは残る）。
        /// **この復号前の値での照合（OpenTouryo#634 の H-3）は、Open棟梁 4.0 で既定ではやめる**（OpenTouryo#645）。
        /// 4.0 に上げると `RT-237.2` と `RT-237.4` の (2) が落ちる。
        /// **それまでに直してもらうため、復号前の値で通ったら `client_id` を OPERATION に記録する**（#320）。
        /// **振る舞い（通る・通らない）は変えない。** 秘密は出さない。
        ///
        /// **英数字だけの値では、どちらも同じ文字列になる**ので、この分岐は効かない。
        ///
        /// **切り替えは Open棟梁 の `AuthenticationHeader.GetCredentials`（照合を渡す版）が行う**（#294）。
        /// ここで渡すのは**照合**で、**読むだけ**（設定・ストアの参照）なので、副作用は無い。
        /// **照合は `ClientAuthentication` を呼ばない**（#294）。
        /// **あちらは失敗を数え、成功で数えた分を消す**（#305 の段階 2）ので、
        /// **ここで呼ぶと、記号を含む値の 1 回の失敗が 2 回と数えられていた**（この後に呼び出し側がもう一度認証する）。
        /// **方法（`token_endpoint_auth_method`）とロックアウトは、その本番の認証で見る。**
        /// **フォーム（`client_secret_post`）の値は復号しない。**
        /// そちらは枠組みが既に復号しており、二重に復号すると壊れる。
        /// </remarks>
        public static bool GetBasicCredentials(
            string authHeader, out string client_id, out string client_secret)
        {
            bool ret = AuthenticationHeader.GetCredentials(authHeader,
                CmnEndpoints.MatchesClientSecret,
                out client_id, out client_secret, out bool usedRawValue);

            if (usedRawValue)
            {
                // 符号化せずに送るクライアント（Open棟梁 4.0 では通らなくなる。#320）
                Logging.MyOperationTraceForRawBasicCredentials(client_id);
            }

            return ret;
        }

        /// <summary>登録された client_secret と一致するか（数えない・記録しない）</summary>
        /// <param name="client_id">client_id</param>
        /// <param name="client_secret">client_secret</param>
        /// <returns>一致すれば true</returns>
        /// <remarks>
        /// **`GetBasicCredentials` が、復号の前後のどちらを使うかを決めるためだけに使う。**
        /// **登録が空なら一致としない**（`ClientAuthentication` と同じく、空と空の一致を作らない）。
        /// </remarks>
        private static bool MatchesClientSecret(string client_id, string client_secret)
        {
            if (string.IsNullOrEmpty(client_id) || string.IsNullOrEmpty(client_secret))
            {
                return false;
            }

            string registeredSecret = Helper.GetInstance().GetClientSecret(client_id);

            return !string.IsNullOrEmpty(registeredSecret)
                && Touryo.Infrastructure.Public.Security.FixedTimeComparer.AreEqual(client_secret, registeredSecret); // 定数時間の比較（OpenTouryo#735。#459）
        }

        #endregion

        #region 検証する側の alg（#262）

        /// <summary>`client_assertion` で受ける alg（#262）</summary>
        /// <remarks>
        /// **この一覧が、広告（`token_endpoint_auth_signing_alg_values_supported`）と、
        /// 登録値の検証（`token_endpoint_auth_signing_alg`）の両方を決める。**
        ///
        /// **検証鍵は、ヘッダの alg と登録の鍵から作る**（`VerifyingJwsOf`。検証鍵 `JWS` を受ける `JwtAssertion.Verify`。OpenTouryo#664。#395）。
        ///
        /// | alg | 鍵 |
        /// |---|---|
        /// | `RS256`・`PS256` | 登録の RSA 公開鍵（`jwk_rsa_publickey`）・`jwks_uri` の RSA の鍵 |
        /// | `ES256` | 登録の EC 公開鍵（`jwk_ecdsa_publickey`。P-256）・`jwks_uri` の EC の鍵 |
        ///
        /// **以前は `RS256`・`ES256` だけだった**（JWK を受ける版の `JwtAssertion.Verify` が、`kty` で RS256 か ES256 に決めていた）。
        /// **PS256 を使う FAPI のクライアントは、認証できなかった**（FAPI 1.0 Advanced §8.6。#395）。
        /// **FAPI の登録は、さらに `FapiTokenEndpointAuthSigningAlgs` に絞る**（RS256 を断る）。
        /// **Request Object（`RequestObjectSigningAlgs`）と同じ 3 つ**にそろえた。
        /// </remarks>
        public static readonly string[] TokenEndpointAuthSigningAlgs = new string[]
        {
            JwtConst.RS256, JwtConst.PS256, JwtConst.ES256
        };

        /// <summary>FAPI の登録（`client_mode` が `fapi1`・`fapi2`・`fapi_ciba`）が、`client_assertion` で使ってよい alg（#395）</summary>
        /// <remarks>
        /// **FAPI 1.0 Advanced §8.6**（「Both clients and authorization servers: shall use PS256 or ES256 algorithms」）、
        /// **FAPI 2.0 Security Profile §5.4.1**（PS256・ES256・EdDSA。**EdDSA は扱っていない**）、
        /// **FAPI-CIBA ID1 §7.10**（「shall use PS256 or ES256 algorithms」）。
        /// **`TokenEndpointAuthSigningAlgs` の部分集合**であること。Request Object の `FapiRequestObjectSigningAlgs`（#370）と同じ。
        /// </remarks>
        public static readonly string[] FapiTokenEndpointAuthSigningAlgs = new string[]
        {
            JwtConst.PS256, JwtConst.ES256
        };

        /// <summary>CIBA の署名した要求（`request`）で受ける alg（#395）</summary>
        /// <remarks>
        /// **この一覧が、広告（`backchannel_authentication_request_signing_alg_values_supported`）と、検証の両方を決める。**
        /// **FAPI-CIBA ID1 §7.10 は PS256 か ES256 を求める**（RS256 は受けない。§7.6 は FAPI 1.0 Advanced §8.6 に従うとする）。
        /// **以前は `ES256` だけだった**（JWK を受ける版の `RequestObject.VerifyCiba` が ES256 に固定）。
        /// **検証鍵は、ヘッダの alg と登録の鍵から作る**（`CmnRequestObjectEndpoint.SelectCibaVerifyingJws`。OpenTouryo#664）。
        /// </remarks>
        public static readonly string[] CibaRequestSigningAlgs = new string[]
        {
            JwtConst.PS256, JwtConst.ES256
        };

        /// <summary>`client_assertion` のヘッダの alg を受けてよいか（#262・#395）</summary>
        /// <param name="client_id">アサーションの iss（クライアント）</param>
        /// <param name="alg">ヘッダの alg</param>
        /// <returns>受けてよければ true</returns>
        /// <remarks>
        /// | 確かめること | 根拠 |
        /// |---|---|
        /// | `TokenEndpointAuthSigningAlgs` に在る | この実装が扱う alg（広告と同じ一覧） |
        /// | 登録の `token_endpoint_auth_signing_alg` が在れば、それと同じ | OIDC Registration 1.0 §2（#262） |
        /// | FAPI の登録（`fapi1`・`fapi2`・`fapi_ciba`）なら、`FapiTokenEndpointAuthSigningAlgs` に在る | FAPI 1.0 Advanced §8.6、FAPI 2.0 Security Profile §5.4.1、FAPI-CIBA ID1 §7.10（#395） |
        ///
        /// **`fapi_ciba` も含める**（FAPI-CIBA ID1 §7.10「shall use PS256 or ES256 algorithms」）。
        /// **同じ登録の CIBA の署名した要求も RS256 を断る**（`CibaRequestSigningAlgs`）ので、扱いがそろう。
        /// </remarks>
        internal static bool AllowsClientAssertionAlg(string client_id, string alg)
        {
            bool fapi = Helper.GetInstance().IsFapiProfileClient(client_id);

            return !string.IsNullOrEmpty(alg)
                && Array.IndexOf(CmnEndpoints.TokenEndpointAuthSigningAlgs, alg) >= 0
                && CmnEndpoints.AllowsVerifyingAlg(
                    Helper.GetInstance().GetTokenEndpointAuthSigningAlg(client_id),
                    CmnEndpoints.TokenEndpointAuthSigningAlgs, alg)
                && (!fapi || Array.IndexOf(CmnEndpoints.FapiTokenEndpointAuthSigningAlgs, alg) >= 0);
        }

        /// <summary>JWK（JSON の文字列）と alg から、検証鍵を作る（#395）</summary>
        /// <param name="jwkJson">JWK の JSON（空なら null を返す）</param>
        /// <param name="alg">ヘッダの alg（受けてよいと決めたもの）</param>
        /// <param name="unlabeledRsaAlg">JWK に alg の無い RSA の鍵を使う、ただ 1 つの alg（`UnlabeledRsaAlgOf`。#552）</param>
        /// <returns>検証鍵（**鍵の種類が alg と合わない・鍵の alg と違う・RSA の鍵が短い・読めなければ null**）</returns>
        /// <remarks>
        /// **鍵の種類が alg と合わなければ、使わない**（`JwsFactory.IsSameKeyType`。EC は曲線まで見る。RFC 8725 §3.1）。
        /// **鍵の alg と違う alg でも、使わない**（`IsTheKeyAlg`。RFC 8725 §3.1「each key MUST be used with exactly one algorithm」。#552）。
        /// **以前は鍵の種類しか見ず、1 つの RSA の鍵で RS256 と PS256 の両方を受けていた**（Open棟梁 の `JwsFactory` も JWK の alg を見ない）。
        /// **2048 ビットより短い RSA の鍵も使わない**（`JwsFactory.HasAcceptableKeyLength`。RFC 7518 §3.3・§3.5、FAPI 2.0 Security Profile §5.4.1。#477）。
        /// **登録の種別によらず当て、登録の列の鍵と `jwks_uri` の鍵の両方に当たる**（`jwks_uri` の鍵は登録の後に変わるので、登録のときでなく、検証のときに見る）。
        /// **判定は Open棟梁 の部品に寄せた**（OpenTouryo#749・#754。#477 で置いた同じ判定を外した。#491）。
        /// **部品の検証（`JwtAssertion`・`RequestObject`）も長さを見るが、ここで先に外す** —
        /// 短い鍵しか無い登録を「使える鍵が無い」と判じて、Request Object の `error_description` に鍵の長さを書くため（#477）。
        /// **登録の値が壊れていても例外にしない**（#294。Open棟梁 の `JwsFactory` も、外から来る値で例外にしない）。
        /// </remarks>
        internal static JWS VerifyingJwsOf(string jwkJson, string alg, string unlabeledRsaAlg)
        {
            if (string.IsNullOrEmpty(jwkJson) || string.IsNullOrEmpty(alg))
            {
                return null;
            }

            JObject jwk;

            try
            {
                jwk = JToken.Parse(jwkJson) as JObject;
            }
            catch (Newtonsoft.Json.JsonException)
            {
                return null;
            }

            return (jwk != null && JwsFactory.IsSameKeyType(jwk, alg)
                    && CmnEndpoints.IsTheKeyAlg(jwk, alg, unlabeledRsaAlg)
                    && JwsFactory.HasAcceptableKeyLength(jwk))
                ? JwsFactory.CreateFromJwk(alg, jwk) : null;
        }

        /// <summary>alg が、その鍵を使うただ 1 つの alg か（RFC 8725 §3.1。#552）</summary>
        /// <param name="jwk">JWK（種類は `IsSameKeyType` で alg と合うと確かめたもの）</param>
        /// <param name="alg">ヘッダの alg</param>
        /// <param name="unlabeledRsaAlg">JWK に alg の無い RSA の鍵を使う alg（`UnlabeledRsaAlgOf`）</param>
        /// <returns>その鍵の alg なら true</returns>
        /// <remarks>
        /// 鍵の alg は、次の順で 1 つに決める（人の判断。#552）。
        ///
        /// | 順 | 鍵の alg |
        /// |---|---|
        /// | 1 | **JWK の `alg`**（RFC 7517 §4.4。登録の列の鍵・`jwks_uri` の鍵とも）。**文字列でなければ、どの alg にも使わない** |
        /// | 2 | JWK に `alg` が無い RSA の鍵は、**登録の `*_signing_alg`**（その JWT の登録項目） |
        /// | 3 | それも無ければ **既定**：FAPI の登録・CIBA の要求は `PS256`（RS256 を受けない）、ほかは `RS256` |
        ///
        /// **JWK に `alg` が無い EC の鍵は、曲線で alg が 1 つに決まる**（P-256 は ES256。`IsSameKeyType` が見る）ので、ここでは絞らない。
        /// </remarks>
        internal static bool IsTheKeyAlg(JObject jwk, string alg, string unlabeledRsaAlg)
        {
            JToken keyAlg = jwk[JwtConst.alg];

            if (keyAlg != null)
            {
                return keyAlg.Type == JTokenType.String && (string)keyAlg == alg;
            }

            JToken kty = jwk[JwtConst.kty];

            if (kty != null && kty.Type == JTokenType.String && (string)kty == JwtConst.RSA)
            {
                return alg == unlabeledRsaAlg;
            }

            return true;
        }

        /// <summary>JWK に alg の無い RSA の鍵を使う、ただ 1 つの alg を決める（RFC 8725 §3.1。#552）</summary>
        /// <param name="registeredAlg">その JWT の登録項目の alg（`token_endpoint_auth_signing_alg`・`request_object_signing_alg`。無ければ空）</param>
        /// <param name="rs256NotAllowed">RS256 を受けない（FAPI の登録・CIBA の要求）なら true</param>
        /// <returns>alg（登録が在ればそれ、無ければ `PS256` か `RS256`）</returns>
        /// <remarks>
        /// **登録が無いときの既定は、受ける一覧の RSA の alg のうち、先頭のもの**（RS256 を受けなければ PS256）。
        /// **登録の alg が RSA の alg でなければ（ES256 など）、RSA の鍵はどの alg にも合わない**（ヘッダの alg も登録で絞られるので、元から使われない）。
        /// </remarks>
        internal static string UnlabeledRsaAlgOf(string registeredAlg, bool rs256NotAllowed)
        {
            if (!string.IsNullOrEmpty(registeredAlg))
            {
                return registeredAlg;
            }

            return rs256NotAllowed ? JwtConst.PS256 : JwtConst.RS256;
        }

        /// <summary>JWT Bearer グラント（RFC 7523 §2.1）の `assertion` で受ける alg（#294・#410）</summary>
        /// <remarks>
        /// **`client_assertion`（`TokenEndpointAuthSigningAlgs`）とそろえる**（#410）。**鍵は、列の RSA・EC の鍵と `jwks_uri` の鍵のうち、alg に合うもの**（`JwtBearerVerifyingJws`）。
        /// **以前は列の RSA の鍵だけで `RS256` だけ**だった（#294）。
        /// **FAPI の登録での制限は置かない** — **このグラントを通せるのは normal の登録だけ**（`ClientModePolicy` の EX-7）。
        /// **登録の `token_endpoint_auth_signing_alg` でも絞らない**（クライアント認証の JWT の登録項目。OIDC Registration 1.0 §2。グラントの assertion は別物）。
        /// </remarks>
        public static readonly string[] JwtBearerSigningAlgs = new string[]
        {
            JwtConst.RS256, JwtConst.PS256, JwtConst.ES256
        };

        /// <summary>JWT Bearer グラントの `assertion` の検証鍵の候補を作る（#410）</summary>
        /// <param name="iss">assertion の iss（client_id）</param>
        /// <param name="assertion">assertion（JWS）</param>
        /// <returns>検証鍵の候補（**0 件なら、alg が受ける一覧に無いか、alg に合う鍵が無い**）</returns>
        /// <remarks>
        /// **鍵は、列の RSA・EC の鍵と、`jwks_uri` から引いた鍵**（`KeysFromJwksUri`。控え・知らない kid の取り直し・行き先の判定は、クライアント認証と同じ）。
        /// **ヘッダの alg と鍵の種類が食い違う鍵は、候補に入れない**（`VerifyingJwsOf`。RFC 8725 §3.1）。
        /// **JWK に alg の無い RSA の鍵は、登録の `token_endpoint_auth_signing_alg` が RSA の alg（RS・PS）ならその alg、ほかは RS256 でだけ使う**
        /// （このグラントには登録項目が無い。**同じ鍵を `client_assertion` と同じ 1 つの alg で使う**。RFC 8725 §3.1。#552）。
        /// **ES256 などを登録したクライアントの RSA の鍵は、`client_assertion` には使われないので、従来どおり RS256 で使う。**
        /// </remarks>
        internal static List<JWS> JwtBearerVerifyingJws(string iss, string assertion)
        {
            List<JWS> candidates = new List<JWS>();
            string alg = JwtReader.TryReadAlg(assertion);

            if (string.IsNullOrEmpty(iss) || string.IsNullOrEmpty(alg)
                || Array.IndexOf(CmnEndpoints.JwtBearerSigningAlgs, alg) < 0)
            {
                return candidates;
            }

            List<string> keys = new List<string>()
            {
                JwtUtil.DecodeRegisteredJwk(Helper.GetInstance().GetJwkRsaPublickey(iss)),
                JwtUtil.DecodeRegisteredJwk(Helper.GetInstance().GetJwkECDsaPublickey(iss))
            };

            keys.AddRange(CmnEndpoints.KeysFromJwksUri(iss, assertion, "JWT bearer assertion"));

            string registeredAlg = Helper.GetInstance().GetTokenEndpointAuthSigningAlg(iss) ?? "";
            string unlabeledRsaAlg = CmnEndpoints.UnlabeledRsaAlgOf(
                (registeredAlg.StartsWith("RS", StringComparison.Ordinal) || registeredAlg.StartsWith("PS", StringComparison.Ordinal))
                    ? registeredAlg : "", false);

            foreach (string key in keys)
            {
                JWS jws = CmnEndpoints.VerifyingJwsOf(key, alg, unlabeledRsaAlg);

                if (jws != null)
                {
                    candidates.Add(jws);
                }
            }

            return candidates;
        }

        /// <summary>Request Object（`/ros` / `/par` / `request`）で受ける alg（#262・#370）</summary>
        /// <remarks>
        /// **この一覧が、広告（`request_object_signing_alg_values_supported`）と、
        /// 登録値の検証（`request_object_signing_alg`）と、画面の選択肢を決める**（#262）。
        ///
        /// **検証鍵は、ヘッダの alg と登録の鍵から作る**（`CmnRequestObjectEndpoint.SelectVerifyingJws`。#370）。
        ///
        /// | alg | 鍵 |
        /// |---|---|
        /// | `RS256`・`PS256` | 登録の RSA 公開鍵（`jwk_rsa_publickey`） |
        /// | `ES256` | 登録の EC 公開鍵（`jwk_ecdsa_publickey`。P-256） |
        ///
        /// **以前は `RS256` だけだった**（使っていた `RequestObject.Verify` の版が `JWS_RS256_Param` 固定だったため）。
        /// **FAPI は `RS256` を認めない**（FAPI 1.0 Advanced §8.6、FAPI 2.0 Security Profile §5.4.1）ので、
        /// **FAPI 2.0 Message Signing・FAPI 1.0 Advanced を満たせなかった**（#370）。
        /// **FAPI の登録は、さらに `FapiRequestObjectSigningAlgs` に絞る。**
        /// **CIBA の `request` は別**（`VerifyCiba` で `ES256`。仕様でも別の登録項目）。
        /// </remarks>
        public static readonly string[] RequestObjectSigningAlgs = new string[]
        {
            JwtConst.RS256, JwtConst.PS256, JwtConst.ES256
        };

        /// <summary>FAPI の登録（`client_mode` が `fapi1`・`fapi2`）が、Request Object で使ってよい alg（#370）</summary>
        /// <remarks>
        /// **FAPI 1.0 Advanced §8.6**（PS256 か ES256 を使う。RS256 などの RSASSA-PKCS1-v1_5 は使わない）、
        /// **FAPI 2.0 Security Profile §5.4.1 の 1**（PS256・ES256・EdDSA。**EdDSA は扱っていない**）。
        /// **`RequestObjectSigningAlgs` の部分集合**であること。
        /// </remarks>
        public static readonly string[] FapiRequestObjectSigningAlgs = new string[]
        {
            JwtConst.PS256, JwtConst.ES256
        };

        #endregion

        #region 登録されたクライアント認証の方法（#307 の段階 3）

        /// <summary>この配備が扱う `token_endpoint_auth_method`（#307 の段階 3）</summary>
        /// <remarks>
        /// **この一覧が、広告（`token_endpoint_auth_methods_supported`）と、
        /// 登録値の検証（`AllowsAuthMethod` / 動的登録）と、画面の選択肢を決める。**
        ///
        /// **4 つとも、検証する側は実装済みである**
        /// （秘密は `ClientAuthentication`、`private_key_jwt` は #239 / #129 の段階 2、
        /// `tls_client_auth` は #226）。
        ///
        /// **`none`（パブリック クライアント。RFC 7591 §2）も受ける**（#294）。
        /// **認証しないことの明示**で、**認可コードは PKCE だけで引き換える**（`MayUsePkceOnly`）。
        /// **照会の口（introspect）の広告には出さない**（`AuthenticatingMethods`）。**失効の口（revoke）は、公開クライアントを `client_id` だけで受けるので出す**（#508）。
        /// </remarks>
        public static readonly string[] TokenEndpointAuthMethods = new string[]
        {
            OAuth2AndOIDCEnum.AuthMethods.client_secret_basic.ToStringByEmit(),
            OAuth2AndOIDCEnum.AuthMethods.client_secret_post.ToStringByEmit(),
            OAuth2AndOIDCEnum.AuthMethods.private_key_jwt.ToStringByEmit(),
            OAuth2AndOIDCEnum.AuthMethods.tls_client_auth.ToStringByEmit(),
            CmnEndpoints.TokenEndpointAuthMethodNone
        };

        /// <summary>`token_endpoint_auth_method` の `none`（パブリック クライアント。RFC 7591 §2。#294）</summary>
        /// <remarks>**値の本体は `Const.TokenEndpointAuthMethodNone`**（`Helper` も使うため）。</remarks>
        public const string TokenEndpointAuthMethodNone = Const.TokenEndpointAuthMethodNone;

        /// <summary>認証する方法だけ（`none` を除く。introspect の広告。#294。revoke は #508 から `none` も受ける）</summary>
        public static string[] AuthenticatingMethods
        {
            get
            {
                return CmnEndpoints.TokenEndpointAuthMethods
                    .Where(x => x != CmnEndpoints.TokenEndpointAuthMethodNone).ToArray();
            }
        }

        /// <summary>資格情報で認証した証明か（秘密を持つクライアントか。#367）</summary>
        /// <param name="proof">ClientAuthentication などが返した証明</param>
        /// <returns>client_secret・private_key_jwt・mTLS なら true（PKCE だけ・証明なしは false）</returns>
        /// <remarks>
        /// **RFC 9449 §5 : 秘密を持つクライアントの refresh_token は、DPoP の鍵に縛らない**
        /// （クライアント認証で既に縛られている）。**公開クライアントの refresh_token は縛る。**
        /// </remarks>
        public static bool IsConfidentialProof(ClientModePolicy.Proof proof)
        {
            return proof == ClientModePolicy.Proof.ClientSecret
                || proof == ClientModePolicy.Proof.ClientSecretAndPkce
                || proof == ClientModePolicy.Proof.PrivateKeyJwt
                || proof == ClientModePolicy.Proof.Mtls;
        }

        /// <summary>`token_endpoint_auth_method` に `none` を登録したクライアントか（#294）</summary>
        /// <param name="client_id">client_id</param>
        /// <returns>`none` なら true</returns>
        private static bool IsRegisteredAsPublic(string client_id)
        {
            return Helper.GetInstance().GetTokenEndpointAuthMethod(client_id)
                == CmnEndpoints.TokenEndpointAuthMethodNone;
        }

        /// <summary>認可コードを、PKCE だけで（クライアント認証なしに）引き換えてよいか（C-40。#294）</summary>
        /// <param name="client_id">client_id</param>
        /// <returns>よければ true</returns>
        /// <remarks>
        /// | 登録の `token_endpoint_auth_method` | PKCE だけ |
        /// |---|---|
        /// | **`none`**（パブリックの明示） | **通す** |
        /// | **空**（明示しない） | **通す**（**従来どおり**。雛形のネイティブは秘密を持ったまま PKCE だけで引き換えている。SPA は秘密を外した） |
        /// | **それ以外**（認証の方法を明示した） | **通さない**（RFC 6749 §4.1.3 : コンフィデンシャル クライアントは認証する） |
        ///
        /// **空を通すのは、既定の挙動を変えないため**である。**閉じたいクライアントは、方法を明示する。**
        /// </remarks>
        private static bool MayUsePkceOnly(string client_id)
        {
            string registered = Helper.GetInstance().GetTokenEndpointAuthMethod(client_id);

            return string.IsNullOrEmpty(registered)
                || registered == CmnEndpoints.TokenEndpointAuthMethodNone;
        }

        /// <summary>refresh_token を、クライアント認証なしに（client_id だけで）使ってよい公開クライアントか（#506）</summary>
        /// <param name="client_id">client_id</param>
        /// <returns>よければ true</returns>
        /// <remarks>
        /// **RFC 6749 §6 は、コンフィデンシャル クライアントか、資格情報を発行したクライアントにだけ、更新での認証を求める。**
        /// **以前は refresh_token の経路が資格情報の認証を必須にしていた**ので、秘密を持たないクライアント（SPA・ネイティブ）は、
        /// 受け取った refresh_token で更新できなかった（`invalid_client`。#506）。
        ///
        /// - **PKCE だけで引き換えてよい登録**（`MayUsePkceOnly`。方法が空か `none`）**で、資格情報を何も持たないものに限る**
        ///   （`client_secret`・`jwk_rsa_publickey`・`jwk_ecdsa_publickey`・`jwks_uri` のどれも無い）。
        ///   **秘密を持つクライアントは、方法が空でも、従来どおり認証が要る**（雛形の `Native_Application` など）
        /// - **公開クライアントの refresh_token は、入れ替え（#188）と DPoP の鍵の縛り（#311）で守る**（RFC 9700 §4.14.2）。
        ///   どちらも既にあり、`IsConfidentialProof` が偽の証明（`None`）で働く
        /// - **使える登録種別は、`ClientModePolicy` の refresh_token の行で決まる**（`Proof.Any` は normal と device。device は #634 で足した）。
        ///   **FAPI の登録（fapi1・fapi2）を、この経路で通さないのは、表の並び（`PrivateKeyJwt`・`Mtls` の行だけが FAPI を通す）による。**
        ///   **表に、FAPI を通す `Any`・`None` の行を足すと、資格情報を持たない FAPI の登録が、認証なしに更新できるようになる**
        ///   （そうした登録は、認可コードを PKCE だけで引き換えられない（#500）ので、今は refresh_token を受け取れない）
        /// </remarks>
        private static bool IsPublicClientForRefresh(string client_id)
        {
            Helper helper = Helper.GetInstance();

            return !string.IsNullOrEmpty(client_id)
                && helper.HasClient(client_id)
                && CmnEndpoints.MayUsePkceOnly(client_id)
                && string.IsNullOrEmpty(helper.GetClientSecret(client_id))
                && string.IsNullOrEmpty(helper.GetJwkRsaPublickey(client_id))
                && string.IsNullOrEmpty(helper.GetJwkECDsaPublickey(client_id))
                && string.IsNullOrEmpty(helper.GetJwksUri(client_id));
        }

        /// <summary>秘密を持たない（身元を確かめられない）クライアントか（#555）</summary>
        /// <param name="client_id">client_id</param>
        /// <returns>そうなら true</returns>
        /// <remarks>
        /// **判定は `IsPublicClientForRefresh`（#506）と同じ**（方法が空か `none` で、`client_secret`・鍵・`jwks_uri` のどれも持たない）。
        /// **認可エンドポイントは、このクライアントの要求では、記録した同意で同意の画面を飛ばさない**
        /// （ASVS 5.0.0 10.7.1・RFC 6749 §10.2。ほかのアプリが `redirect_uri` を横取りして認可を始めても、PKCE は攻撃者が作るので防げない）。
        /// **秘密を持ったまま PKCE だけで引き換える登録（雛形の `Native_Application`）は当たらない**（#506 の判定で、秘密を持つ側になる）。
        /// </remarks>
        public static bool IsClientWithoutCredentials(string client_id)
        {
            return CmnEndpoints.IsPublicClientForRefresh(client_id);
        }

        /// <summary>資格情報を何も添えない、公開クライアントの要求か（refresh_token のグラント・`/revoke`・PAR。#506・#508・#507）</summary>
        /// <param name="client_id">client_id</param>
        /// <param name="client_secret">client_secret</param>
        /// <param name="clientAssertion">client_assertion</param>
        /// <param name="x509">提示されたクライアント証明書</param>
        /// <returns>そうなら true（クライアント認証なしに、client_id だけで受けてよい）</returns>
        /// <remarks>
        /// - **秘密・`client_assertion` が無く**、**`tls_client_auth` の登録の証明書でもなく**、`IsPublicClientForRefresh` に当たる
        /// - **呼び出し元は、証明を `None` とし、提示された証明書を縛りに使わない**（認証で確かめていないため。#346）
        /// - **`/revoke` も、公開クライアントは `client_id` で自分を示す**（RFC 7009 §2.1・§5。#508）。
        ///   **`/introspect` には使わない**（資源サーバの口。RFC 7662 §2.1 は何らかの認可を求める）
        /// - **PAR の口も、トークン エンドポイントと同じ規則で受ける**（RFC 9126 §2。#507）。**証明は、預ける要求の PKCE で決める**（`CmnRequestObjectEndpoint.PkceProofOf`）
        /// </remarks>
        public static bool IsPublicClientRequest(
            string client_id, string client_secret, string clientAssertion, X509Certificate2 x509)
        {
            return string.IsNullOrEmpty(client_secret) && string.IsNullOrEmpty(clientAssertion)
                && (x509 == null
                    || Helper.GetInstance().GetTokenEndpointAuthMethod(client_id)
                        != OAuth2AndOIDCEnum.AuthMethods.tls_client_auth.ToStringByEmit())
                && CmnEndpoints.IsPublicClientForRefresh(client_id);
        }

        /// <summary>JWT Bearer グラントの assertion の aud が、この IdP を指しているか（#294・#398）</summary>
        /// <param name="payload">assertion の payload（署名は別に確かめること）</param>
        /// <returns>指していれば true</returns>
        /// <remarks>
        /// **認可グラント（RFC 7523 §2.1）の assertion だけに使う。** 受ける値は `JwtBearerAudiences`（トークン エンドポイントの URL か issuer）。
        /// **クライアント認証の assertion は `IsClientAssertionAudience`**（issuer だけ。RFC 10070 §4。#398）。
        ///
        /// **配列の aud は受けない。** RFC 7519 §4.1.3 は配列を認めるが、
        /// **RFC 10070 §4（RFC 7523 を更新し、§3 の 3 を置き換えた）は、クライアント認証の JWT の aud を issuer の唯一の値に限り、
        /// そうでない JWT を断ることを求める**（MUST）。**issuer を含む要素 2 つ以上の配列も断る**（#397。Open棟梁 も同じ。OpenTouryo#697）。
        /// **要素 1 つの配列も、こちらは受けない**（Open棟梁 は受ける。OpenTouryo#654。`RT-294.54`。#336）。
        /// **認可グラントについて、RFC 10070 §4 は配列を断ることを求めていない**が、こちらはクライアント認証と同じく文字列に限る（求める利用者がいない）。
        /// **適合性テスト（5.3.4）の `test-array-as-audience-for-client-JWT-assertion` は、`[issuer, ダミー]` を受けることを求める。**
        /// これは置き換えられた RFC 7523 §3 の 3（「含む」）には沿うが、RFC 10070 §4 とは食い違うので、**MPAS では落ちるのが正しい**（#397）。
        /// </remarks>
        private static bool IsAssertionAudience(JObject payload)
        {
            string aud = JwtUtil.StringClaimOf(payload, OAuth2AndOIDCConst.aud);

            return !string.IsNullOrEmpty(aud)
                && CmnEndpoints.JwtBearerAudiences().Contains(aud);
        }

        /// <summary>JWT Bearer グラントの assertion の aud として受ける値（#294・#398）</summary>
        /// <returns>トークン エンドポイントの URL・issuer</returns>
        /// <remarks>
        /// **RFC 10070 §4 の 1 は、認可グラントでは、認可サーバを issuer かトークン エンドポイントの URL で示してよいとしている**（クライアント認証とは違う）。
        /// **Open棟梁 の `JwtAssertion.Verify` に渡す期待値と、`IsAssertionAudience` の判定を、この 1 か所で決める**
        /// （2 か所で集合がずれると、片方で通ってもう片方で断る）。
        /// </remarks>
        private static string[] JwtBearerAudiences()
        {
            return new string[]
            {
                Config.OAuth2AuthorizationServerEndpointsRootURI + Config.OAuth2TokenEndpoint,
                CmnServerParams.IssuerId
            };
        }

        /// <summary>クライアント認証の assertion の aud として受ける値（#294・#371・#398）</summary>
        /// <param name="endpointUrl">受けた口の URL（**CIBA の口と、CIBA のトークン要求のときだけ使う**。ほかの口の URL・null・空は無視する）</param>
        /// <returns>issuer（CIBA の口では、トークン エンドポイントの URL と CIBA の口の URL も。CIBA のトークン要求では、トークン エンドポイントの URL も）</returns>
        /// <remarks>
        /// **issuer だけ**（RFC 10070 §4：クライアント認証の JWT の aud は issuer を唯一の値とし、
        /// **トークン エンドポイントの URL を audience にしてはならない**。§5：PAR も同じく、PAR の口の URL を受けていた規定を外した）。
        /// **以前はトークン エンドポイントの URL も受け、PAR の口では PAR の URL も受けていた**（#294・#371）。
        /// **改訂の理由は、aud を広く受けることで成り立つ攻撃の型（audience injection）である**（#398）。
        ///
        /// **CIBA の流れだけは、以前のまま**（**RFC 10070 は CIBA を直接の対象にしていない**。人と決めた。#398）。**CIBA Core が改訂されたら見直す。**
        ///
        /// | 口 | 受ける aud | 渡す endpointUrl |
        /// |---|---|---|
        /// | `/ciba_authz` | issuer・トークン エンドポイントの URL・CIBA の口の URL（**CIBA Core 1.0 §7.1 の MUST**） | CIBA の口の URL |
        /// | `/token` の CIBA のグラント（ポーリング） | issuer・トークン エンドポイントの URL | トークン エンドポイントの URL |
        /// | ほか（`/token` のほかのグラント・`/par`・`/revoke` など） | **issuer だけ** | null（渡しても無視する） |
        ///
        /// **トークン エンドポイントの URL は、渡したときだけ受ける。** `/token` のほかのグラントは渡さないので issuer だけになる。
        ///
        /// **Open棟梁 の `JwtAssertion.Verify` に渡す期待値と、`IsClientAssertionAudience` の判定を、この 1 か所で決める**
        /// （2 か所で集合がずれると、片方で通ってもう片方で断る）。
        /// </remarks>
        private static string[] ClientAssertionAudiences(string endpointUrl)
        {
            string cibaUrl = Config.OAuth2AuthorizationServerEndpointsRootURI + Config.CibaAuthorizeEndpoint;

            string tokenUrl = Config.OAuth2AuthorizationServerEndpointsRootURI + Config.OAuth2TokenEndpoint;

            if (!string.IsNullOrEmpty(endpointUrl) && endpointUrl == cibaUrl)
            {
                return new string[] { CmnServerParams.IssuerId, tokenUrl, cibaUrl };
            }

            if (!string.IsNullOrEmpty(endpointUrl) && endpointUrl == tokenUrl)
            {
                // CIBA のトークン要求（`GrantCiba`）だけが渡す。
                return new string[] { CmnServerParams.IssuerId, tokenUrl };
            }

            return new string[] { CmnServerParams.IssuerId };
        }

        /// <summary>クライアント認証の assertion の aud が、そのクライアントに認められた値か（#323・#398）</summary>
        /// <param name="payload">assertion のペイロード</param>
        /// <param name="client_id">署名を検証したクライアント（assertion の iss）</param>
        /// <param name="endpointUrl">受けた口の URL（CIBA の口・CIBA のトークン要求のときだけ使う。`ClientAssertionAudiences`）</param>
        /// <returns>認められた値か</returns>
        /// <remarks>
        /// **issuer の文字列だけ**（RFC 10070 §4。CIBA の流れの例外は `ClientAssertionAudiences`。#398）。配列は受けない（`IsAssertionAudience` の remarks）。
        /// **fapi2 の登録は、口によらず issuer だけ**（FAPI 2.0 Security Profile §5.3.2.1 の "shall only accept its issuer identifier value"。#323）。
        /// </remarks>
        private static bool IsClientAssertionAudience(JObject payload, string client_id, string endpointUrl)
        {
            string aud = JwtUtil.StringClaimOf(payload, OAuth2AndOIDCConst.aud);

            if (string.IsNullOrEmpty(aud))
            {
                return false;
            }

            if (Helper.GetInstance().GetClientMode(client_id) == OAuth2AndOIDCEnum.ClientMode.fapi2.ToStringByEmit())
            {
                return aud == CmnServerParams.IssuerId;
            }

            return CmnEndpoints.ClientAssertionAudiences(endpointUrl).Contains(aud);
        }

        /// <summary>`client_assertion`・JWT Bearer の `assertion` の寿命の上限（秒。#626）</summary>
        public const long MaxAssertionLifetimeSeconds = 60 * 60;

        /// <summary>寿命の上限に足す、時計のずれの許容幅（秒。Open棟梁 の部品の `nbf` と同じ。OpenTouryo#689）</summary>
        public const long AssertionClockSkewSeconds = 10;

        /// <summary>`client_assertion`・JWT Bearer の `assertion` の `exp` が、今から上限（60 分）の内か（#626）</summary>
        /// <param name="exp">`exp`（NumericDate。検証で過ぎていないことを確かめ済み）</param>
        /// <param name="now">今（UNIX 時間の秒）</param>
        /// <returns>上限の内なら true</returns>
        /// <remarks>
        /// **以前は `exp` に上限が無く、10 年後の `exp` の `client_assertion` も受けた。** **使い切りの記録（`UsedOnceProvider`）は `exp` の後まで持つ**ので、
        /// **寿命の長い JWT を送るたびに、記録が `exp` まで溜まった**（`jti` の無い JWT Bearer の `assertion` は、`exp` まで何度でも使えた）。
        /// **RFC 7523 §3 は、`exp` が不当に遠い JWT を断ってよい（MAY）とする。** 上限は、CIBA の署名した要求（#388）・FAPI の Request Object（#336）と同じ 60 分（定数。人の判断）。
        /// **記録を書く前に確かめる**（長すぎる JWT で `jti` を使い済みにしない）。
        /// </remarks>
        public static bool IsWithinAssertionLifetime(decimal exp, long now)
        {
            return exp <= now + CmnEndpoints.MaxAssertionLifetimeSeconds + CmnEndpoints.AssertionClockSkewSeconds;
        }

        /// <summary>JWT Bearer グラントの `assertion` の寿命が、上限（60 分）の内か（#626）</summary>
        /// <param name="assertion">assertion（検証に通ったもの）</param>
        /// <returns>上限の内なら true（`exp` が読めなければ false）</returns>
        /// <remarks>**`jti` の有無によらず確かめる**（`jti` の無い assertion は記録しないので、`exp` まで何度でも使える）。</remarks>
        internal static bool IsJwtBearerAssertionWithinLifetime(string assertion)
        {
            JObject payload = JwtUtil.TryReadPayloadAsIs(assertion);

            //  **`exp` は、部品の検証と同じ読み方で読む**（`TryUseClientAssertionOnce` と同じ）。
            return CmnJwtToken.TryReadNumericDate(payload?[OAuth2AndOIDCConst.exp], true, out decimal exp)
                && CmnEndpoints.IsWithinAssertionLifetime(exp, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        }

        /// <summary>使った `client_assertion` と JWT Bearer の `assertion` を記録する名前の空間（`UsedOnceProvider`。#587）</summary>
        /// <remarks>**2 つを同じ空間に置く**（互いに流用させない。#550）。</remarks>
        internal const string JwtAssertionKind = "jwt-assertion";

        /// <summary>認証に通った client_assertion を、1 回だけ使わせる（OIDC Core 1.0 §9。#472）</summary>
        /// <param name="assertion">client_assertion（検証に通ったもの）</param>
        /// <param name="iss">iss（認証したクライアント）</param>
        /// <returns>初めて使うなら true。**`jti` が無い・文字列でない、2 回目、記録できない**なら false</returns>
        /// <remarks>
        /// - **`jti` は必須**（OIDC Core 1.0 §9 は REQUIRED。**無ければ 1 回だけを確かめられない**ので断る。#472 で決めた）
        /// - **`exp` まで記録を持つ**（`UsedOnceProvider` の名前の空間 `jwt-assertion`。`exp` は検証で確かめ済み。#587 で、表 `ClientAssertion` から移した）
        /// - **日付に変えずに読み直す**（既定の読み方は、日付の形の `jti` を Date にし、文字列として読めない。OpenTouryo#662・#403）
        /// - **断る理由はログに残す**（`jti` の値は出さない）
        /// </remarks>
        internal static bool TryUseClientAssertionOnce(string assertion, string iss)
        {
            JObject payload = JwtUtil.TryReadPayloadAsIs(assertion);

            JValue jti = payload?[OAuth2AndOIDCConst.jti] as JValue;
            decimal exp;

            if (jti == null || jti.Type != JTokenType.String || string.IsNullOrEmpty((string)jti))
            {
                Logging.MyOperationTrace(string.Format(
                    "The client authentication of {0} was refused. (The client assertion has no jti)", iss));
                return false;
            }

            //  **`exp` は、部品の検証と同じ読み方で読む**（文字列の数字も受ける。**Open棟梁 の `JwtAssertion.Create*` は文字列で書く**）。
            if (!CmnJwtToken.TryReadNumericDate(payload?[OAuth2AndOIDCConst.exp], true, out exp))
            {
                // 検証に通っていれば、ここには来ない（念のため）。
                return false;
            }

            //  **寿命は 60 分まで**（#626。記録を書く前に断る）。
            if (!CmnEndpoints.IsWithinAssertionLifetime(exp, DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
            {
                Logging.MyOperationTrace(string.Format(
                    "The client authentication of {0} was refused. (The client assertion expires too far in the future)", iss));
                return false;
            }

            if (!UsedOnceProvider.TryRecord(
                CmnEndpoints.JwtAssertionKind,
                UsedOnceProvider.CreateId(iss, (string)jti),
                UsedOnceProvider.KeepUntil((double)exp)))
            {
                Logging.MyOperationTrace(string.Format(
                    "The client authentication of {0} was refused. (The client assertion was already used)", iss));
                return false;
            }

            return true;
        }

        /// <summary>JWT Bearer グラントの assertion を、`jti` が在れば 1 回だけ使わせる（RFC 8725 §2.8。#550）</summary>
        /// <param name="assertion">assertion（検証に通ったもの）</param>
        /// <param name="iss">iss（assertion を署名したクライアント）</param>
        /// <returns>**初めて使う、または `jti` が無い**なら true。**`jti` が文字列でない、2 回目、記録できない**なら false</returns>
        /// <remarks>
        /// - **`client_assertion` と同じ記録（`iss` と `jti` の組）に書く**（`TryUseClientAssertionOnce`）。
        ///   **2 つの JWT は、同じ鍵・同じ `iss`・`sub` で、`aud` の issuer も両方で通る**ので、受ける側で見分けられない。
        ///   **以前はこちらの口が記録を見ず、クライアント認証に使った `client_assertion` を、`exp` まで何度でもグラントとして受けた**（#550）。
        ///   **`client_assertion` は `jti` が必須**なので、どちらの口を先に使っても、もう一方で断られる
        /// - **`jti` が無ければ記録せずに通す**（RFC 7523 §3 は `jti` を MAY とする。人の判断。**`jti` の無い JWT は `client_assertion` に使えない**ので、流用にはならない）
        /// - **呼び出し側は、ほかのすべての確かめを終えてから呼ぶ**（断る要求で `jti` を使い済みにしない。#472 と同じ）
        /// - **断る理由はログに残す**（`jti` の値は出さない）
        /// </remarks>
        internal static bool TryUseJwtBearerAssertionOnce(string assertion, string iss)
        {
            JObject payload = JwtUtil.TryReadPayloadAsIs(assertion);

            JToken jtiToken = payload?[OAuth2AndOIDCConst.jti];

            if (jtiToken == null || jtiToken.Type == JTokenType.Null)
            {
                return true;
            }

            JValue jti = jtiToken as JValue;
            decimal exp;

            if (jti == null || jti.Type != JTokenType.String || string.IsNullOrEmpty((string)jti))
            {
                //  **在るのに記録できない形**（文字列でない・空）は、通すと使い切りを回り込めるので断る。
                Logging.MyOperationTrace(string.Format(
                    "The jwt bearer assertion of {0} was refused. (The jti is not a string)", iss));
                return false;
            }

            //  **`exp` は、部品の検証と同じ読み方で読む**（`TryUseClientAssertionOnce` と同じ）。
            if (!CmnJwtToken.TryReadNumericDate(payload?[OAuth2AndOIDCConst.exp], true, out exp))
            {
                // 検証に通っていれば、ここには来ない（念のため）。
                return false;
            }

            if (!UsedOnceProvider.TryRecord(
                CmnEndpoints.JwtAssertionKind,
                UsedOnceProvider.CreateId(iss, (string)jti),
                UsedOnceProvider.KeepUntil((double)exp)))
            {
                Logging.MyOperationTrace(string.Format(
                    "The jwt bearer assertion of {0} was refused. (The assertion was already used)", iss));
                return false;
            }

            return true;
        }

        /// <summary>assertion の署名・iss・aud・期限を検証する（読めない形なら false。#294・#336）</summary>
        /// <param name="assertion">assertion（JWT）</param>
        /// <param name="jws">検証鍵（`VerifyingJwsOf` で、ヘッダの alg と鍵から作ったもの。#395）</param>
        /// <param name="iss">期待する iss（assertion の iss から鍵を引いたクライアント）</param>
        /// <param name="endpointUrl">受けた口の URL（CIBA の口・CIBA のトークン要求のときだけ使う。`ClientAssertionAudiences`。#398）</param>
        /// <param name="sub">sub</param>
        /// <returns>検証できれば true</returns>
        /// <remarks>
        /// **クライアント認証（`client_assertion`）に使う。**
        /// **期待する iss・aud を渡す版の `JwtAssertion.Verify`（OpenTouryo#654）を使う**（#336）。
        /// **検証鍵 `JWS` を受ける版**（OpenTouryo#664。#395）。
        /// 以前の版は iss・aud を照合せず（`[Obsolete]`）、sub・nbf も見なかった。
        ///
        /// - **aud は issuer だけ**（CIBA の流れの例外は `ClientAssertionAudiences`。RFC 10070 §4。#398）。
        ///   **登録の種別ごとの絞り込み**（fapi2 は issuer だけ。#323）と、**文字列に限ること**（RT-294.54。RFC 10070 §4。#397）は、
        ///   **呼び出し側が `IsClientAssertionAudience`・`IsAssertionAudience` で続けて行う**
        ///   （Open棟梁 は要素 1 つの配列も受けるが、こちらは受けない）
        /// - **sub は在ることだけ**を Open棟梁 が確かめる。**クライアント認証なら、呼び出し側が iss と照合する**
        /// - **外から来た値では、例外にならない**（OpenTouryo#654 の版は、読めない形を false にする。#337）。
        ///   **以前の版は `aud` の配列などで例外を投げ、HTTP 500 だった**（#294 でこの catch を入れた）
        /// - **catch に落ちるのは、登録の鍵が壊れているとき**（JWK の JSON として読めない、`n`・`e` などが無い）。
        ///   **運用の誤りなので、認証の失敗にして理由を残す。**
        ///   iss・aud が空のとき（`ArgumentNullException`）も落ちるが、呼び出し側は空の iss・鍵では呼ばない
        /// </remarks>
        private static bool TryVerifyAssertion(
            string assertion, JWS jws, string iss, string endpointUrl, out string sub)
        {
            //  **署名の alg は、渡した検証鍵で決まる**（検証鍵 `JWS` を受ける版。OpenTouryo#664。#395）。
            //    **ヘッダの alg が鍵の alg と違えば、Open棟梁 が false を返す**（RFC 8725 §3.1）。
            //    確かめる中身（iss・aud・sub・exp・nbf）は、JWT Bearer グラントの版（`TryVerifyJwtBearerAssertion`）と同じ（aud の一覧だけが違う）。
            try
            {
                return JwtAssertion.Verify(
                    assertion, iss,
                    CmnEndpoints.ClientAssertionAudiences(endpointUrl),
                    out sub, out string _, out JObject _, jws);
            }
            catch (Exception ex)
            {
                // 登録の鍵が壊れている（上の remarks）。
                Logging.MyOperationTrace(string.Format(
                    "The assertion could not be verified. ({0})", ex.GetType().Name));

                sub = "";
                return false;
            }
        }

        /// <summary>JWT Bearer グラントの assertion の署名・iss・aud・期限を、検証鍵の候補で検証する（#294・#336・#410）</summary>
        /// <param name="assertion">assertion（JWT）</param>
        /// <param name="candidates">検証鍵の候補（`JwtBearerVerifyingJws`）</param>
        /// <param name="iss">期待する iss</param>
        /// <returns>どれかの候補で検証できれば true</returns>
        /// <remarks>
        /// **aud はトークン エンドポイントの URL か issuer**（`JwtBearerAudiences`。RFC 10070 §4 の 1。#398）。
        /// **検証鍵 `JWS` を受ける版**（OpenTouryo#664）。**ヘッダの alg が鍵の alg と違えば、Open棟梁 が false を返す**（RFC 8725 §3.1）。
        /// **以前は JWK を受ける版で、鍵の種類から alg を決めていた**（RS256 だけ。#410 で `client_assertion` とそろえた）。
        /// **sub は、ここでは照合しない**（在ることは Open棟梁 が見る。**値は、呼び出し側が `client_id` と照らす**。#553）。
        /// **登録の鍵が壊れているなど、例外のときは、その候補を失敗として次へ進む**（理由はログに残す。鍵は出さない）。
        /// </remarks>
        internal static bool TryVerifyJwtBearerAssertion(string assertion, List<JWS> candidates, string iss)
        {
            foreach (JWS jws in candidates)
            {
                try
                {
                    if (JwtAssertion.Verify(
                        assertion, iss,
                        CmnEndpoints.JwtBearerAudiences(),
                        out string _, out string _, out JObject _, jws))
                    {
                        return true;
                    }
                }
                catch (Exception ex)
                {
                    Logging.MyOperationTrace(string.Format(
                        "The assertion could not be verified. ({0})", ex.GetType().Name));
                }
            }

            return false;
        }

        /// <summary>この証明で、このクライアントを通してよいか（#307 の段階 3）</summary>
        /// <param name="client_id">client_id</param>
        /// <param name="proof">実際に示された証明</param>
        /// <returns>通してよければ true</returns>
        /// <remarks>
        /// **登録された `token_endpoint_auth_method` と、実際の証明を突き合わせる。**
        ///
        /// | 登録 | 通す証明 |
        /// |---|---|
        /// | **空**（未登録） | **`ClientSecret` だけ**（＝ `client_secret_basic` / `client_secret_post` を暗黙に許す） |
        /// | `client_secret_basic` / `client_secret_post` | **`ClientSecret`** |
        /// | **`private_key_jwt`** | **`PrivateKeyJwt`** |
        /// | **`tls_client_auth`** | **`Mtls`** |
        /// | **`none`** | **通さない**（パブリック クライアント。#294） |
        /// | **既知でない値** | **通さない**（登録の誤り。#224 の段階 2 と同じ方針） |
        ///
        /// **つまり「強い方法は明示が要る」。** **鍵や DN を登録しただけでは、その方法では通らない。**
        /// **以前は「登録されている資格のどれかで通る」**作りだったため、
        /// **登録で求めた強さが効かなかった。**
        ///
        /// **`client_secret_basic` と `client_secret_post` は区別しない。**
        /// **どちらで来たかを、この層は知らない**（口が `client_id` ＋ `client_secret` に
        /// 正規化して渡す）。**どちらを登録しても、両方が通る。**
        ///
        /// **断ったときは、運用のログに残す** — **資格情報は合っていたのに通らない**ので、
        /// **残さないと配備側で原因が分からない。** **秘密そのものは書かない。**
        ///
        /// **呼ぶのは「資格情報が合った後」である。** 失敗の数え（#305 の段階 2）は
        /// 従来どおり呼び出し側で行われる（**方法の違いも、認証の失敗として数える**）。
        /// </remarks>
        private static bool AllowsAuthMethod(string client_id, ClientModePolicy.Proof proof)
        {
            string registered = Helper.GetInstance().GetTokenEndpointAuthMethod(client_id);

            bool allowed;

            if (string.IsNullOrEmpty(registered))
            {
                // **明示が無ければ、秘密ベースの 2 つだけ**（#307 の段階 3 の決定）。
                allowed = (proof == ClientModePolicy.Proof.ClientSecret);
            }
            else if (Array.IndexOf(CmnEndpoints.TokenEndpointAuthMethods, registered) < 0)
            {
                // **既知でない値が登録されている**（設定の誤り）。
                allowed = false;
            }
            else if (registered == CmnEndpoints.TokenEndpointAuthMethodNone)
            {
                // **パブリック クライアントは認証しない**（#294）。**秘密を持っていても、それでは通さない。**
                allowed = false;
            }
            else if (registered == OAuth2AndOIDCEnum.AuthMethods.private_key_jwt.ToStringByEmit())
            {
                allowed = (proof == ClientModePolicy.Proof.PrivateKeyJwt);
            }
            else if (registered == OAuth2AndOIDCEnum.AuthMethods.tls_client_auth.ToStringByEmit())
            {
                allowed = (proof == ClientModePolicy.Proof.Mtls);
            }
            else
            {
                // client_secret_basic / client_secret_post
                allowed = (proof == ClientModePolicy.Proof.ClientSecret);
            }

            if (!allowed)
            {
                Logging.MyOperationTrace(string.Format(
                    "The client authentication of {0} was refused. "
                    + "(the registered token_endpoint_auth_method is \"{1}\", but the client proved \"{2}\")",
                    client_id,
                    string.IsNullOrEmpty(registered) ? "(empty)" : registered,
                    proof.ToString()));
            }

            return allowed;
        }

        #endregion

        #region 検証する側の alg（#262。続き）

        /// <summary>登録された alg で絞ってよいか（#262）</summary>
        /// <param name="registeredAlg">登録された alg（null / 空 なら絞らない）</param>
        /// <param name="supported">受ける集合</param>
        /// <param name="actualAlg">実際に来た JWT のヘッダの alg</param>
        /// <returns>通してよければ true</returns>
        /// <remarks>
        /// **3 つに分かれる。**
        ///
        /// | 登録 | 判定 |
        /// |---|---|
        /// | 無い（null / 空） | **通す**（従来どおり。絞らない） |
        /// | 在るが、**受ける集合に無い値** | **拒否**（不正な登録。#224 と同じ方針） |
        /// | 在って、受ける集合の値 | **実際の alg と一致したときだけ通す** |
        ///
        /// **実際の alg が読めないとき（JWT でない等）は拒否**する。
        /// </remarks>
        internal static bool AllowsVerifyingAlg(
            string registeredAlg, string[] supported, string actualAlg)
        {
            if (string.IsNullOrEmpty(registeredAlg))
            {
                // 登録が無い ＝ 絞らない。
                return true;
            }

            if (Array.IndexOf(supported, registeredAlg) < 0)
            {
                // **受ける集合に無い値が登録されている**（設定の誤り）。
                return false;
            }

            return !string.IsNullOrEmpty(actualAlg)
                && registeredAlg == actualAlg;
        }

        #endregion

        #region 経路の無い口の、登録種別と証明（#504）

        /// <summary>経路（グラント）の無い口（`/revoke`・`/introspect`）で、クライアント認証の証明を登録種別と突き合わせる（#504）</summary>
        /// <param name="client_id">認証したクライアント</param>
        /// <param name="proof">クライアント認証で証明したこと</param>
        /// <param name="err">断るときのエラー（`unauthorized_client`）を入れる辞書</param>
        /// <returns>続けてよければ true</returns>
        /// <remarks>
        /// **FAPI 1.0 Advanced §5.2.2 の 14 は、機密クライアントの認証を MTLS か `private_key_jwt` に限る**（FAPI 2.0 も同じ）。
        /// **口を名指ししていないので、MPAS はクライアントを認証するすべての口に当てる**（#504 の決め）。
        /// **RFC 7009 §2.1 は、RFC 6749 §2.3 のクライアント認証（トークン エンドポイントと同じ）を求める。**
        /// **RFC 7662 §2.1 は「何らかの認可（クライアント認証など）」を求めるだけ**で、方法は決めていない。MPAS は `/revoke` と同じクライアント認証にしている（#239）。
        /// そのため、**トークン エンドポイントと同じ表（`ClientModePolicy`）の、どれかの経路で許す証明だけを通す**（`IsAllowedOnAnyFlow`。表の許す範囲の和集合）。
        /// **以前は証明を捨てていた**ので、方法を明示していない fapi1・fapi2 の登録（と fapi_ciba の秘密の登録）が、秘密で取り消し・照会できた。
        ///
        /// - **エラーは `unauthorized_client`（400。RFC 6749 §5.2）**：トークン エンドポイント・`/par`（#503）・`/ciba_authz`（#501）とそろえる。
        ///   RFC 7009 §2.2.1 は RFC 6749 §5.2 の形に従う。**RFC 7662 §2.3 の 401 は「資格情報が無効」なときで、ここは資格情報が正しい**（認証は通っている）ので当たらないと読む
        /// - **既知でない登録種別（空・書き間違い）は断る**（`ClientModePolicy.TryParse`。トークン エンドポイントも断る）
        /// </remarks>
        public static bool CheckProofOnTokenManagement(
            string client_id, ClientModePolicy.Proof proof, Dictionary<string, string> err)
        {
            if (ClientModePolicy.TryParse(
                    Helper.GetInstance().GetClientMode(client_id), out OAuth2AndOIDCEnum.ClientMode clientMode)
                && ClientModePolicy.IsAllowedOnAnyFlow(clientMode, proof))
            {
                return true;
            }

            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);
            err.Add(OAuth2AndOIDCConst.error_description, "This client authentication is not allowed for this client.");
            return false;
        }

        #endregion

        #endregion

        #endregion
    }
}