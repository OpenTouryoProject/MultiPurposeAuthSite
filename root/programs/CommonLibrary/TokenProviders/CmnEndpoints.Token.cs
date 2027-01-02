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
//* クラス日本語名  ：CmnEndpoints（ライブラリ）の トークン エンドポイント
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/29  玄人 幸道         新規（CmnEndpoints.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         Device の refresh_token を返し、異常系・CIBA の client_assertion・refresh_token の照合を直した（#294）
//*  2026/10/29  玄人 幸道         PKCE と private_key_jwt / mTLS を併用できるようにし、PKCE だけの引き換えを登録で絞る。client_credentials / JWT Bearer の sub をクライアントにする。Device の登録種別・ROPC の時間差を直した（#294）
//*  2026/10/29  玄人 幸道         code_verifier の不一致を invalid_grant で返す（RFC 7636 §4.6。#294）
//*  2026/10/30  玄人 幸道         消された利用者・SecurityStamp が変わった利用者の refresh_token を断る（#294）
//*  2026/10/30  玄人 幸道         device_code の引き換えで client_assertion（private_key_jwt）も受ける（#294）
//*  2026/11/01  玄人 幸道         登録された鍵・JWT のクレームの読み出しを Util/Sts/JwtUtil から呼ぶ（#321）
//*  2026/11/06  玄人 幸道         JWT Bearer の assertion を、期待する iss・aud を渡す版の JwtAssertion.Verify で検証する（OpenTouryo#654。#336）
//*  2026/11/06  玄人 幸道         JWT Bearer の assertion の検証のコメントを、Open棟梁 の現状（OpenTouryo#654）に合わせた（#337）
//*  2026/11/09  玄人 幸道         DPoP・クライアント証明書を必須にした登録では、それの無いトークン要求を断る（全グラント。#346 の段階 2）
//*  2026/11/09  玄人 幸道         client_credentials・ROPC・device_code でも、証明書でトークンを縛る（以前は縛っていなかった。JWT Bearer は必須にした登録だけ。#346）
//*  2026/11/10  玄人 幸道         expires_in を JSON の数値で返すよう、応答の型を Dictionary<string, object> にした（#353）
//*  2026/11/10  玄人 幸道         応答の組み立てに client_id を渡すようにした（暗号化した id_token の中の JWS の alg。#355）
//*  2026/11/13  玄人 幸道         秘密を持つクライアントの refresh_token は DPoP の鍵に縛らない（RFC 9449 §5）。fapi2 の登録は refresh_token を入れ替えない（FAPI 2.0 Security Profile §5.3.2.1。#367）
//*  2026/11/14  玄人 幸道         CIBA・Device のトークン要求で、auth_req_id・device_code を出したクライアントと照合する（#387）
//*  2026/11/17  玄人 幸道         JWT Bearer グラントの aud の判定を、クライアント認証と分けた（JwtBearerAudiences）。CIBA のトークン要求は、トークン エンドポイントの URL も受ける（#398）
//*  2026/11/19  玄人 幸道         JWT Bearer グラントの assertion を、列の RSA・EC の鍵と jwks_uri の鍵で、RS256・PS256・ES256 を受けて検証するようにした（#410）
//*  2026/11/23  玄人 幸道         証明書に縛る箇所のコメントに、DPoP の証明が在れば縛らないことを書いた（#423）
//*  2026/11/24  玄人 幸道         送信者の拘束の確かめに、経路と証明を渡す（fapi2 の登録の強制を、許された組み合わせだけに掛ける。#429）
//*  2026/11/29  玄人 幸道         ROPC で資格情報が通らないときの error を、access_denied から invalid_grant にした（RFC 6749 §5.2。#443）
//*  2026/12/06  玄人 幸道         error_description を地域化せずに引く（ErrorDescriptions.Of。RFC 6749 §5.2。#474）
//*  2026/12/08  玄人 幸道         PKCE だけの証明のコメントを、fapi1 を通さない表に合わせた（#500）
//*  2026/12/09  玄人 幸道         秘密を持たないクライアント（方法が空か none で、資格情報を持たない）の refresh_token の更新を、client_id だけで受ける（RFC 6749 §6。RFC 9700 §4.14.2。#506）
//*  2026/12/09  玄人 幸道         公開クライアントの判定を IsPublicClientRequest にまとめた（/revoke と共有。#508）
//*  2026/12/15  玄人 幸道         JWT Bearer のグラントの assertion の sub を、client_id（= iss）だけ受けるようにした（RFC 7523 §3 の 2.B・RFC 8725 §3.8。#553）
//*  2026/12/15  玄人 幸道         JWT Bearer のグラントの assertion を、jti が在れば 1 回だけ使わせるようにした（RFC 8725 §2.8。#550）
//*  2026/12/17  玄人 幸道         入れ替えで、一族の最初の発行の時刻を引き継ぐ（絶対の期限。ASVS 5.0.0 10.4.8。#556）
//*  2026/12/18  玄人 幸道         ROPC で、古い形のパスワードのハッシュ（SuccessRehashNeeded）も成功として扱い、今の形に置き換える。E2E 専用の利用者のハッシュを戻すフックを足した（#575）
//*  2026/12/19  玄人 幸道         ROPC は、2FA を有効にした利用者と、2FA を求める利用者（RequireTwoFactorFor）を断るようにした（OWASP ASVS 5.0.0 6.3.3。#569）
//*  2026/12/20  玄人 幸道         STS 専用モードの ROPC は、パスワードを外のストアで確かめる（#595）
//*  2026/12/29  玄人 幸道         refresh_token での更新で、範囲を今の登録の範囲で絞り直し、空になれば invalid_grant で断るようにした（新しい refresh_token には元の範囲を預ける。RFC 6749 §6。#627）
//*  2026/12/30  玄人 幸道         JWT Bearer の assertion の寿命が 60 分を超えたら、invalid_grant で断るようにした（#626）
//*  2026/12/30  玄人 幸道         device の登録にも refresh_token を発行する（ClientModePolicy の refresh_token の行に device を足した。#634）
//*  2026/12/30  玄人 幸道         refresh_token での更新で、要求の scope を読み、元の範囲の中に狭める。外なら消費する前に invalid_scope で断る（RFC 6749 §6。#632）
//*  2026/12/31  玄人 幸道         ROPC は、ID 連携だけでサインインさせるドメインの利用者を断るようにした（#639）
//*  2026/12/31  玄人 幸道         ROPC で、メアドが未確認の利用者を断るようにした（#642）
//*  2027/01/02  玄人 幸道         ROPC の失敗（居ない利用者・パスワードの誤り・ロックアウト）を操作ログに残す（OWASP ASVS 5.0.0 16.3.1。#654）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;
#if NETFX
using MultiPurposeAuthSite.Entity;
#endif
using MultiPurposeAuthSite.Data;

using MultiPurposeAuthSite.Password;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Util.Sts;
using MultiPurposeAuthSite.Util.Test;

using System;
using System.Linq;
using System.Collections.Generic;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;

#if NETFX
using Microsoft.AspNet.Identity;
#else
using Microsoft.AspNetCore.Identity;
# endif

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.FastReflection;
using Touryo.Infrastructure.Public.Security.Jwt;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>CmnEndpoints（トークン エンドポイント）</summary>
    public partial class CmnEndpoints
    {
        #region TokenEndpoint

        #region GrantAuthorizationCodeCredentials

        /// <summary>
        /// GrantAuthorizationCodeCredentials
        /// Authorization Codeグラント種別
        /// </summary>
        /// <param name="grant_type">string</param>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="assertion">string</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="code">string</param>
        /// <param name="code_verifier">string</param>
        /// <param name="redirect_uri">string</param>
        /// <param name="dPoPProof">DPoP の証明（#311 の段階 1。無ければ空）</param>
        /// <param name="ret">Dictionary(string, object)（**`expires_in` は数値**。#353）</param>
        /// <param name="err">Dictionary(string, string)</param>
        /// <returns>成否</returns>
        public static bool GrantAuthorizationCodeCredentials(
            string grant_type, string client_id, string client_secret,
            string assertion, X509Certificate2 x509, string dPoPProof,
            string code, string code_verifier, string redirect_uri,
            out Dictionary<string, object> ret, out Dictionary<string, string> err)
        {
            ret = null;

            string jwkString = "";
            err = new Dictionary<string, string>();

            //  **DPoP の証明が在れば検証する**（#311 の段階 1）。
            //    **ここで見るのは、code を使う前**である — **断った後に retry できるように。**
            if (!CmnEndpoints.CheckDPoP(dPoPProof, out string jkt, err))
            {
                return false;
            }

            //  **提示された証明書を取っておく**（#346）。**クライアント認証は、証明書で認証しなかったとき x509 を null にする**ので、
            //    **送信者の拘束を必須にした登録では、こちらで縛る**（`CheckSenderConstraint`）。
            X509Certificate2 presentedX509 = x509;

            if (Config.EnableAuthorizationCodeGrantType)
            {
                // この要求で、クライアントが何を証明したか（#224）。
                //   以前は水準（permittedLevel）を持ち、登録種別との大小で判定していた。
                //   いまは「経路 × 証明 → 通す登録種別」を ClientModePolicy の表で引く。
                ClientModePolicy.Proof proof = ClientModePolicy.Proof.None;

                #region 認証

                bool authned = false;
                if (grant_type.ToLower() == OAuth2AndOIDCConst.AuthorizationCodeGrantType)
                {
                    //  **まず、送られてきた資格情報でクライアントを認証する。PKCE は、その後で別に検証する**（#294）。
                    //    **以前は「code_verifier が在り、client_secret が無い」を先に見て、PKCE だけで認証していた**ので、
                    //    **client_assertion（private_key_jwt）と mTLS が無視された**（FAPI 2.0 は PKCE と、そのどちらかを両方求める）。
                    //
                    //    | 送られてきたもの | 認証 | 証明（ClientModePolicy） |
                    //    |---|---|---|
                    //    | client_assertion | private_key_jwt | PrivateKeyJwt |
                    //    | client_secret | 秘密 | ClientSecret（PKCE も在れば ClientSecretAndPkce） |
                    //    | 証明書（登録が tls_client_auth） | mTLS | Mtls |
                    //    | code_verifier だけ | **PKCE だけ**（登録が空か none のときだけ。C-40） | PkceS256 / PkcePlain |
                    //
                    //    **証明書は、登録が tls_client_auth のときだけ見る** — 他の登録で証明書を出しても、
                    //    **以前と同じく、PKCE だけの経路に進める**（証明書を出すかどうかは、TLS の設定次第のため）。
                    bool pkceVerified = false;

                    //  **PKCE の検証に落ちたか**（F1。#294）。**クライアント認証の失敗とは分けて返す**（下）。
                    bool pkceFailed = false;

                    if (!string.IsNullOrEmpty(assertion))
                    {
                        // private_key_jwt（client_id はアサーションから得る）
                        authned = CmnEndpoints.ClientAuthentication(
                            assertion, out client_id, ref x509, out proof);
                    }
                    else if (!string.IsNullOrEmpty(client_secret)
                        || (x509 != null
                            && Helper.GetInstance().GetTokenEndpointAuthMethod(client_id)
                                == OAuth2AndOIDCEnum.AuthMethods.tls_client_auth.ToStringByEmit()))
                    {
                        // client_secret（basic / post）または mTLS
                        authned = CmnEndpoints.ClientAuthentication(
                            client_id, client_secret, ref x509, out proof);
                    }
                    else if (!string.IsNullOrEmpty(code_verifier))
                    {
                        // **パブリック クライアント : PKCE だけで認証する**（client_id & code_verifier）
                        //   **登録で認証の方法を明示したクライアントには許さない**（C-40。#294）。
                        //   **空（明示しない）は、従来どおり許す**（`MayUsePkceOnly`）。
                        if (CmnEndpoints.MayUsePkceOnly(client_id))
                        {
                            authned = CmnEndpoints.VerifyPkce(
                                code, client_id, redirect_uri, code_verifier, out bool usedS256);

                            pkceFailed = !authned;

                            // S256 か plain か（#224）。通す登録種別は ClientModePolicy の表で決まる。
                            //   以前は S256 のとき水準を fapi1 に格上げしていた。表では
                            //   「認可コード × PKCE S256 → normal / device」の 1 行にあたる（fapi1 は #500 で外した。FAPI 1.0 Advanced §5.2.2 の 14・16）。
                            proof = usedS256
                                ? ClientModePolicy.Proof.PkceS256 : ClientModePolicy.Proof.PkcePlain;

                            pkceVerified = true;
                        }
                        else
                        {
                            Logging.MyOperationTrace(string.Format(
                                "The client authentication of {0} was refused. "
                                + "(PKCE alone is not allowed for the registered token_endpoint_auth_method)",
                                client_id));
                        }
                    }
                    else
                    {
                        // 資格情報が何も無い（従来どおり、認証の失敗として扱う）
                        authned = CmnEndpoints.ClientAuthentication(
                            client_id, client_secret, ref x509, out proof);
                    }

                    //  **認証に加えて、PKCE を検証する**（#220 / #294）。
                    //    **PKCE は種別によらない標準的な防壁**で、クライアント認証と併用される（OAuth 2.1 / FAPI 2.0）。
                    //    **認証は資格情報、PKCE はそれとは別に検証する。両方が通ること。**
                    if (authned && !pkceVerified && !string.IsNullOrEmpty(code_verifier))
                    {
                        authned = CmnEndpoints.VerifyPkce(
                            code, client_id, redirect_uri, code_verifier, out bool _);

                        pkceFailed = !authned;

                        if (proof == ClientModePolicy.Proof.ClientSecret)
                        {
                            proof = ClientModePolicy.Proof.ClientSecretAndPkce;
                        }
                    }

                    //  **code_verifier が合わなければ invalid_grant**（RFC 7636 §4.6。F1。#294）。
                    //    **以前は invalid_client で返していた**（クライアント認証の失敗と区別できなかった）。
                    //    **使用済み・別のクライアントの code・code_challenge の無い code に code_verifier を送った場合も、ここになる**
                    //    （どれも grant の側の誤りである）。
                    if (pkceFailed)
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "Invalid code_verifier.");
                        return false;
                    }
                }

                #endregion

                // **認可要求で code_challenge を送っていたなら、code_verifier は必須**（RFC 7636 §4.6）。
                //   上の分岐は「**クライアントが何を送ってきたか**」で選ばれるため、
                //   **code_verifier を省くと VerifyPkce を通らずに済んでしまう。**
                //   認可要求の側（code に紐づく code_challenge）から見て、必須性を決める。
                //
                //   **逆向き（code_challenge 無しで code_verifier だけ送る）は VerifyPkce が拒否する。**
                if (authned && string.IsNullOrEmpty(code_verifier)
                    && CmnEndpoints.UsedPkce(code, client_id, redirect_uri))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                    err.Add(OAuth2AndOIDCConst.error_description, "code_verifier is required.");
                    return false;
                }

                //  **送信者の拘束を必須にした登録なら、DPoP の証明・クライアント証明書の無い要求を断る**（#346）。
                //    **消費する前に断る**（断られた後に、同じ値でやり直せるように）。
                if (authned && !CmnEndpoints.CheckSenderConstraint(client_id, presentedX509, ref x509, jkt, err,
                    ClientModePolicy.Flow.AuthorizationCode, proof))
                {
                    return false;
                }

                //  **認可要求で `dpop_jkt` を送っていたなら、その鍵の証明でしか引き換えられない**
                //    （RFC 9449 §10。#311 の段階 4）。
                //    **PKCE の必須性を code 側から決めるのと同じ考え**である
                //    （**クライアントが何を送ってきたかでは決めない**）。
                //    **code を消費する前に断る** — **断られた後、同じ code でやり直せる。**
                if (authned && !CmnEndpoints.CheckDPoPJktOfCode(code, jkt, err))
                {
                    return false;
                }

                if (authned)
                {
                    string tokenPayload = AuthorizationCodeProvider.Receive(code, client_id, redirect_uri);

                    #region CheckClientMode

                    // このフローが認められるか？
                    if (CmnEndpoints.CheckClientMode(client_id,
                        ClientModePolicy.Flow.AuthorizationCode, proof,
                        out OAuth2AndOIDCEnum.ClientMode clientMode, out jwkString, out err))
                    {
                        // 継続可
                    }
                    else
                    {
                        // 継続不可
                        // err設定済み
                        return false;
                    }

                    #endregion

                    #region 発行

                    // codeが不正（存在しない・使用済み・別Clientのもの）ならpayloadは空になる（#185）。
                    if (string.IsNullOrEmpty(tokenPayload))
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "Invalid code.");
                        return false;
                    }

                    // access_token
                    // **クレームは、登録された種別（clientMode）で書く**（#220）。
                    //   経路や証明（ClientModePolicy の表。#224）は、トークンの名乗りには使わない。
                    string access_token = CmnAccessToken.ProtectFromPayload(
                        client_id, tokenPayload,
                        DateTimeOffset.Now.Add(Config.OAuth2AccessTokenExpireTimeSpanFromMinutes),
                        x509, clientMode, out string aud, out string sub,
                        // **登録された署名 alg で署名する**（#129 の段階 2）
                        Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id),
                        // **DPoP の鍵に縛る**（#311 の段階 1。**証明が無ければ空**）
                        jkt);

                    // Client認証のclient_idとToken類のaudをチェック
                    if (client_id != aud)
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "The code was not issued to this client.");
                        return false;
                    }

                    // refresh_token
                    // **登録種別で refresh_token の経路を使えないなら、発行しない**（#224 の段階 2）。
                    //   以前は発行していたが、使うと必ず拒否された（受け取ったのに使えない資格情報）。
                    //   **登録で `refresh_token` を申告していないクライアントにも、発行しない**
                    //     （RFC 7591 §2 の `grant_types`。#307 の段階 1。**登録が無ければ絞らない**）。
                    string refresh_token = "";
                    if (Config.EnableRefreshToken
                        && ClientModePolicy.MayUse(clientMode, ClientModePolicy.Flow.RefreshToken)
                        && CmnEndpoints.CheckClientGrantType(client_id, ClientModePolicy.Flow.RefreshToken))
                    {
                        // **公開クライアントなら、access_token を縛った鍵に refresh_token も縛る**
                        //   （RFC 9449 §5。#311 の段階 4）。
                        //   **秘密を持つクライアントの refresh_token は、鍵に縛らない**（同 §5。#367） —
                        //   **クライアント認証で既に縛られている**（更新にはクライアントの資格情報が要る）。
                        // **利用者の SecurityStamp も書く**（#294。更新のときに照合する）。
                        refresh_token = RefreshTokenProvider.Create(
                            CmnEndpoints.BindUserOfRefreshToken(client_id, sub,
                                CmnAccessToken.BindJkt(tokenPayload,
                                    CmnEndpoints.IsConfidentialProof(proof) ? "" : jkt)));
                    }

                    // オペレーション・トレース・ログ出力
                    string name = Helper.GetInstance().GetClientName(client_id);
                    Logging.MyOperationTrace(string.Format(
                        "{0}({1}) passed the 'Authorization Code flow' by {2}({3}).",
                        client_id, name,                                         // Client Account
                        PPIDExtension.GetUserNameFromSub(client_id, sub), sub)); // User Account (PPID化により...)

                    ret = CmnEndpoints.CreateAccessTokenResponse(
                        client_id, access_token, refresh_token, jwkString, jkt);

                    return true;

                    #endregion
                }
                else
                {
                    // クライアント認証エラー（Credential不正
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                    err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                }
            }
            else
            {
                // サポートされていない
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unsupported_grant_type);
                err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.EnableAuthorizationCodeGrantType)));
            }

            return false;
        }

        #endregion

        // Implicit / Hybrid は、認可エンドポイントで発行する（CmnEndpoints.AuthorizeResponse.cs）。
        // CreateAuthZRes4ImplicitFlow
        // CreateAuthNRes4HybridFlow

        #region GrantRefreshTokenCredentials

        /// <summary>
        /// GrantRefreshTokenCredentials
        /// Authorization Codeグラント種別
        /// </summary>
        /// <param name="grant_type">string</param>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="refresh_token">string</param>
        /// <param name="scope">要求の scope（RFC 6749 §6 の OPTIONAL。無ければ空。#632）</param>
        /// <param name="dPoPProof">DPoP の証明（#311 の段階 1。無ければ空）</param>
        /// <param name="ret">Dictionary(string, object)（**`expires_in` は数値**。#353）</param>
        /// <param name="err">Dictionary(string, string)</param>
        /// <returns>成否</returns>
        /// <remarks>
        /// **要求の `scope` は、作るアクセス トークンの範囲だけを狭める**（#632）。**新しい refresh_token には元の範囲を預ける**（RFC 6749 §6 の MUST）。
        /// 作る範囲は「元の範囲 ∩ 要求の scope ∩ 今の登録の範囲（#627）」。
        /// **元の範囲の外を求めたら、または今の登録で絞ると空なら、消費する前に `invalid_scope`**（RFC 6749 §6・§5.2。要求を直して、同じ refresh_token でやり直せる）。
        /// </remarks>
        public static bool GrantRefreshTokenCredentials(
            string grant_type, string client_id, string client_secret, string clientAssertion,
            X509Certificate2 x509, string dPoPProof,
            string refresh_token, string scope, out Dictionary<string, object> ret, out Dictionary<string, string> err)
        {
            ret = null;

            string jwkString = "";
            err = new Dictionary<string, string>();

            //  **DPoP の証明が在れば検証する**（#311 の段階 1）。
            //    **ここで見るのは、code を使う前**である — **断った後に retry できるように。**
            if (!CmnEndpoints.CheckDPoP(dPoPProof, out string jkt, err))
            {
                return false;
            }

            //  **提示された証明書を取っておく**（#346）。**クライアント認証は、証明書で認証しなかったとき x509 を null にする**ので、
            //    **送信者の拘束を必須にした登録では、こちらで縛る**（`CheckSenderConstraint`）。
            X509Certificate2 presentedX509 = x509;

            if (Config.EnableRefreshToken)
            {
                #region 認証

                bool authned = false;
                ClientModePolicy.Proof proof = ClientModePolicy.Proof.None; // 何を証明したか（#224）
                if (grant_type.ToLower() == OAuth2AndOIDCConst.RefreshTokenGrantType)
                {
                    if (CmnEndpoints.IsPublicClientRequest(client_id, client_secret, clientAssertion, x509))
                    {
                        // **公開クライアント : client_id だけで更新を受ける**（RFC 6749 §6。#506）。
                        //   **以前は資格情報の認証を必須にしていた**ので、秘密を持たないクライアントに出した refresh_token が、
                        //   更新で `invalid_client` になった（出す側と使う側の条件が合っていなかった）。
                        //   **守りは、入れ替え（#188）と DPoP の鍵の縛り（#311）**（RFC 9700 §4.14.2。下の `CheckDPoPJktOfRefreshToken`）。
                        //   **証明書は認証で確かめていないので、縛りに使わない**（クライアント認証が、証明書で認証しなかったときと同じ。#346）。
                        authned = true;
                        proof = ClientModePolicy.Proof.None;
                        x509 = null;
                    }
                    else
                    {
                        // client_secret / mTLS / private_key_jwt（#239）
                        authned = CmnEndpoints.ClientAuthentication(
                            client_id, client_secret, clientAssertion,
                            ref x509, out client_id, out proof);
                    }
                }

                #endregion

                //  **送信者の拘束を必須にした登録なら、DPoP の証明・クライアント証明書の無い要求を断る**（#346）。
                //    **消費する前に断る**（断られた後に、同じ値でやり直せるように）。
                if (authned && !CmnEndpoints.CheckSenderConstraint(client_id, presentedX509, ref x509, jkt, err,
                    ClientModePolicy.Flow.RefreshToken, proof))
                {
                    return false;
                }

                //  **縛られた refresh_token は、その鍵の証明と一緒でしか使えない**
                //    （RFC 9449 §5。#311 の段階 4）。
                //    **消費する前に断る** — **断られた後、同じ refresh_token でやり直せる**
                //    （**ローテーションで一族ごと失効させてしまわない**。#188 の段階 3）。
                //  **秘密を持つクライアント（資格情報で認証した要求）では見ない**（同 §5。#367） —
                //    **クライアント認証で縛られている**ので、**別の鍵の証明で更新してよい**
                //    （**以前に縛って出した refresh_token も、ここで縛りが外れる**。下の発行も縛らない）。
                //    **公開クライアント（秘密を持たず、client_id だけで更新する。#506）の refresh_token は、ここで縛りを確かめる。**
                if (authned && !CmnEndpoints.IsConfidentialProof(proof)
                    && !CmnEndpoints.CheckDPoPJktOfRefreshToken(refresh_token, jkt, err))
                {
                    return false;
                }

                //  **他のクライアントの refresh_token なら、消費する前に断る**（#294）。
                //    **以前は `Receive`（消費）の後で `aud` を見ていた**ので、
                //    **他のクライアントが出しただけで使用済みになり**、
                //    **持ち主が次に使うと「再利用」として一族ごと失効した。**
                //    **使用済み・存在しないものは空で通り、後の `Receive` が断る**（断り方は変えない）。
                if (authned)
                {
                    string referred = RefreshTokenProvider.Refer(refresh_token);

                    if (!string.IsNullOrEmpty(referred)
                        && !CmnEndpoints.CheckRefreshTokenOwner(client_id, referred))
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "The refresh_token was not issued to this client.");
                        return false;
                    }
                }

                if (authned)
                {
                    #region CheckClientMode

                    // このフローが認められるか？
                    //   **登録種別を受け取る**（#245）。トークンのクレームに書くため。
                    if (CmnEndpoints.CheckClientMode(client_id,
                        ClientModePolicy.Flow.RefreshToken, proof,
                        out OAuth2AndOIDCEnum.ClientMode clientMode, out jwkString, out err))
                    {
                        // 継続可
                    }
                    else
                    {
                        // 継続不可
                        // err設定済み
                        return false;
                    }

                    #endregion

                    //  **要求の scope を、消費する前に確かめる**（RFC 6749 §6。#632）。
                    //    **以前は読まず、送られても元の範囲（#627 の後は、今の登録で絞った範囲）のまま作っていた。**
                    //    **消費（`Receive`）の前に断る** — **要求を直して、同じ refresh_token でやり直せる**（入れ替えで失わない）。
                    //    **使用済み・存在しないものは確かめずに通し、後の `Receive` が断る**（再利用の検知は変えない。#188）。
                    List<string> requestedScopes = CmnAccessToken.ScopesOf(scope);

                    if (requestedScopes.Count > 0)
                    {
                        string referredPayload = RefreshTokenProvider.Refer(refresh_token);

                        if (!string.IsNullOrEmpty(referredPayload)
                            && !CmnEndpoints.CheckRequestedScopeOfRefreshToken(client_id, referredPayload, requestedScopes, err))
                        {
                            return false;
                        }
                    }

                    #region 発行

                    // **fapi2 の登録は、refresh_token を入れ替えない**（FAPI 2.0 Security Profile §5.3.2.1 の 9。#367）。
                    //   **消費せずに読み**（Refer）、**新しい refresh_token は返さない**（RFC 6749 §6 : 返さなければ、クライアントは今のものを使い続ける）。
                    //   **有効期限は、最初に出した時点から数える**（入れ替えないので延びない）。
                    //   **FAPI 2.0 は送信者の拘束とクライアント認証を求める**ので、入れ替えで盗まれた refresh_token に備える必要が無い。
                    //   **ほかの登録は、従来どおり入れ替える**（#188 の段階 3）。
                    bool rotate = (clientMode != OAuth2AndOIDCEnum.ClientMode.fapi2);

                    // **一族（FamilyId）を引き継ぐ**（#188 の段階 3）。
                    //   使用済みが再び提示されたら、Receive の中で一族ごと失効させ、空を返す。
                    //   **一族の最初の発行の時刻も引き継ぐ**（絶対の期限。入れ替えても延びない。ASVS 5.0.0 10.4.8。#556）。
                    string familyId = "";
                    long? familyIssuedAt = null;
                    string tokenPayload = rotate
                        ? RefreshTokenProvider.Receive(refresh_token, out familyId, out familyIssuedAt)
                        : RefreshTokenProvider.Refer(refresh_token);

                    //  **利用者が消された・SecurityStamp が変わった（パスワードの変更など）なら、断る**（#294）。
                    //    **以前は確かめず、預けた payload から作り直していた**ので、
                    //    **利用者を消しても、パスワードを変えても、取り続けられた。**
                    //    **消費（`Receive`）の後で断る** — **新しいものを出さないので、一族はここで終わる。**
                    if (!string.IsNullOrEmpty(tokenPayload)
                        && !CmnEndpoints.CheckUserOfRefreshToken(client_id, ref tokenPayload))
                    {
                        //  **入れ替えない登録では、消費していない**ので、ここで失効させて終わらせる（#367）。
                        if (!rotate)
                        {
                            RefreshTokenProvider.Delete(refresh_token);
                        }

                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "The refresh_token is no longer valid for the user.");
                        return false;
                    }

                    //  **範囲を、今の登録の範囲で絞り直す**（#627）。**以前は預けた範囲のままで、登録の範囲を狭めても、外した範囲のアクセス トークンを作れた。**
                    //    **絞るのは作るアクセス トークンだけ**（`accessPayload`）。**新しい refresh_token には元の範囲を預ける**（RFC 6749 §6 の MUST。下の `tokenPayload`）。
                    //    **絞った結果が空なら `invalid_grant`**（RFC 6749 §5.2 : refresh_token が無効）。**`invalid_scope` にしない** — **要求に scope は無く**、
                    //    **消費（`Receive`）の後で断るので、この refresh_token はもう使えない**（新しいものを出さないので、一族はここで終わる。上の利用者の確かめと同じ）。
                    //    **登録を戻しても戻らない**（`invalid_scope` は、要求を直せば通るように読める）。
                    string accessPayload = tokenPayload;

                    if (!string.IsNullOrEmpty(tokenPayload)
                        && !CmnEndpoints.NarrowScopeOfRefreshToken(client_id, tokenPayload, out accessPayload))
                    {
                        if (!rotate)
                        {
                            RefreshTokenProvider.Delete(refresh_token);
                        }

                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "None of the scopes of the refresh_token is allowed for the client now.");
                        return false;
                    }

                    //  **要求の scope で狭める**（#632。上で確かめてある）。**新しい refresh_token には元の範囲を預ける**（`tokenPayload` は狭めない）。
                    //    **空になるのは、確かめと消費の間に登録が変わったときだけ**（消費した後なので、上の #627 と同じく一族はここで終わる）。
                    if (!string.IsNullOrEmpty(tokenPayload) && requestedScopes.Count > 0
                        && !CmnEndpoints.RestrictScopeToRequested(accessPayload, requestedScopes, out accessPayload))
                    {
                        if (!rotate)
                        {
                            RefreshTokenProvider.Delete(refresh_token);
                        }

                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_scope);
                        err.Add(OAuth2AndOIDCConst.error_description, "None of the requested scopes is allowed for the client now.");
                        return false;
                    }

                    if (!string.IsNullOrEmpty(tokenPayload))
                    {
                        // access_token
                        // **クレームは、登録された種別（clientMode）で書く**（#245）。
                        //   以前は `ClientMode.normal` を固定で渡しており、
                        //   **更新すると fapi クレームが消えていた**（認可コードで得たトークンには載る）。
                        //   **#239 の段階 3 で fapi1 / fapi2 に refresh を開くまでは、
                        //   normal しか通らなかったので無害だった。** 開いたときの取り残し。
                        //   E2E : FA-6.5（mTLS）/ RT-239.5（private_key_jwt）。
                        string access_token = CmnAccessToken.ProtectFromPayload(
                            client_id, accessPayload,
                            DateTimeOffset.Now.Add(Config.OAuth2AccessTokenExpireTimeSpanFromMinutes),
                            x509, clientMode, out string aud, out string sub,
                            // **登録された署名 alg で署名する**（#129 の段階 2）
                            Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id),
                            // **DPoP の鍵に縛る**（#311 の段階 1。**証明が無ければ空**）
                            jkt);

                        // Client認証のclient_idとToken類のaudをチェック
                        if (client_id != aud)
                        {
                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                            err.Add(OAuth2AndOIDCConst.error_description, "The refresh_token was not issued to this client.");
                            return false;
                        }

                        // **公開クライアントなら、縛りはローテーションしても引き継ぐ**（#311 の段階 4）。
                        //   **引き継がないと、1 回更新するだけで縛りが外れる。**
                        //   **秘密を持つクライアントは縛らない**（RFC 9449 §5。#367。以前に縛ったものも、ここで外れる）。
                        //   **入れ替えない登録（fapi2）は、新しいものを出さない**（上。#367）。
                        //   （`EnableRefreshToken` は、この関数の入口で見ている）
                        string new_refresh_token = rotate
                            ? RefreshTokenProvider.Create(
                                CmnEndpoints.BindUserOfRefreshToken(client_id, sub,
                                    CmnAccessToken.BindJkt(tokenPayload,
                                        CmnEndpoints.IsConfidentialProof(proof) ? "" : jkt)), familyId, familyIssuedAt)
                            : "";

                        // オペレーション・トレース・ログ出力
                        string name = Helper.GetInstance().GetClientName(client_id);
                        Logging.MyOperationTrace(string.Format(
                            "{0}({1}) passed the 'Refresh Token flow' by {2}({3}).",
                            client_id, name,                                         // Client Account
                            PPIDExtension.GetUserNameFromSub(client_id, sub), sub)); // User Account (PPID化により...)

                        ret = CmnEndpoints.CreateAccessTokenResponse(
                            client_id, access_token, new_refresh_token, jwkString, jkt);

                        return true;
                    }
                    else
                    {
                        // refresh_tokenが不正（ローテーション済み・存在しない）（#185）。
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "Invalid refresh_token.");
                    }

                    #endregion
                }
                else
                {
                    // クライアント認証エラー（Credential不正
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                    err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                }
            }
            else
            {
                // サポートされていない
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unsupported_grant_type);
                err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.EnableRefreshToken)));
            }

            return false;
        }

        #endregion

        #region GrantResourceOwnerCredentials

        /// <summary>GrantResourceOwnerCredentials</summary>
        /// <param name="grant_type">string</param>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="dPoPProof">DPoP の証明（#311 の段階 1。無ければ空）</param>
        /// <param name="username">string</param>
        /// <param name="password">string</param>
        /// <param name="scopes">string</param>
        /// <param name="ret">Dictionary(string, object)（**`expires_in` は数値**。#353）</param>
        /// <param name="err">Dictionary(string, string)</param>
        /// <returns>成否</returns>
        /// <remarks>
        /// **このグラントは、利用者のパスワードを `/token` に流す**（RFC 6749 §4.3）。
        /// **雛形の既定では無効**（`EnableResourceOwnerPasswordCredentialsGrantType`）。
        ///
        /// **パスワードの失敗を数える**（#305 の段階 4）。
        ///
        /// **段階 4 より前は、ここだけ数えていなかった。**
        /// **`VerifyHashedPassword` を直に呼んでいて、`SignInManager` を通らない**ため、
        /// **画面のサインインのロックアウトが効かず、何回でも試せた**
        /// （クライアント認証の失敗は数えていたが、**それはクライアントの秘密の話**であって、
        /// **同じ `client_id` の下で利用者名を変えながら試す経路は止まらなかった**）。
        ///
        /// **画面のサインインと同じ数えに合流させた** —
        /// `MaxFailedAccessAttemptsBeforeLockout` /
        /// `DefaultAccountLockoutTimeSpanFromSeconds` /
        /// `UserLockoutEnabledByDefault`（`Users` 表の `AccessFailedCount` と
        /// `LockoutEndDateUtc`）。**別の数えを作らない** —
        /// **口を変えれば回数が戻る、という抜けを作らないため。**
        ///
        /// **応答は、どの場合も同じ `invalid_grant` と同じ `error_description`。**
        /// **「利用者が居ない」「パスワードが違う」「断っている」を区別させない**
        /// （`TC-4.2`・`RT-443.1` が、この区別が付かないことを測っている）。
        ///
        /// **#443 より前は `access_denied` を返していた。** **`access_denied` は認可エンドポイントの値**
        /// （RFC 6749 §4.1.2.1）で、**トークン エンドポイントのエラー（§5.2）には無い。**
        /// **利用者の資格情報が無効なのは `invalid_grant`**（§5.2・§4.3.3）。
        ///
        /// **利用者名が見つからないときは数えられない**（鍵が無い）。
        /// **利用者名を変えながら試す経路は、口ごとのレート制限が頭を打つ**（段階 3）。
        /// </remarks>
        public static bool GrantResourceOwnerCredentials(
            string grant_type, string client_id,
            string client_secret, string clientAssertion, X509Certificate2 x509,
            string dPoPProof, string username, string password, string scopes,
            out Dictionary<string, object> ret, out Dictionary<string, string> err)
        {
            ret = null;

            string jwkString = "";
            err = new Dictionary<string, string>();

            //  **DPoP の証明が在れば検証する**（#311 の段階 1）。
            //    **ここで見るのは、code を使う前**である — **断った後に retry できるように。**
            if (!CmnEndpoints.CheckDPoP(dPoPProof, out string jkt, err))
            {
                return false;
            }

            //  **提示された証明書を取っておく**（#346）。**クライアント認証は、証明書で認証しなかったとき x509 を null にする**ので、
            //    **送信者の拘束を必須にした登録では、こちらで縛る**（`CheckSenderConstraint`）。
            X509Certificate2 presentedX509 = x509;

            if (Config.EnableResourceOwnerPasswordCredentialsGrantType)
            {
                #region 認証

                bool authned = false;
                ClientModePolicy.Proof proof = ClientModePolicy.Proof.None; // 何を証明したか（#224）
                if (grant_type.ToLower() == OAuth2AndOIDCConst.ResourceOwnerPasswordCredentialsGrantType)
                {
                    // client_secret / mTLS / private_key_jwt（#239）
                    authned = CmnEndpoints.ClientAuthentication(
                        client_id, client_secret, clientAssertion,
                        ref x509, out client_id, out proof);
                }

                #endregion

                //  **送信者の拘束を必須にした登録なら、DPoP の証明・クライアント証明書の無い要求を断る**（#346）。
                //    **消費する前に断る**（断られた後に、同じ値でやり直せるように）。
                if (authned && !CmnEndpoints.CheckSenderConstraint(client_id, presentedX509, ref x509, jkt, err,
                    ClientModePolicy.Flow.ResourceOwnerPassword, proof))
                {
                    return false;
                }

                if (authned)
                {
                    #region CheckClientMode

                    // このフローが認められるか？
                    if (CmnEndpoints.CheckClientMode(client_id,
                        ClientModePolicy.Flow.ResourceOwnerPassword, proof,
                        out OAuth2AndOIDCEnum.ClientMode _, out jwkString, out err))
                    {
                        // 継続可
                    }
                    else
                    {
                        // 継続不可
                        // err設定済み
                        return false;
                    }

                    #endregion

                    #region 発行

                    // username=ユーザ名&password=パスワードとして送付されたクレデンシャルを検証する。
                    TestLegacyPassword.ResetOnSignIn(username); // **E2E 専用の利用者だけ、ハッシュを古い形に戻す**（IsDebug ＋ TestUserPWD のときだけ。#575）
                    ApplicationUser user = CmnUserStore.FindByName(username);

                    if (user != null)
                    {
                        //  **断っている間は、正しいパスワードでも通さない**（#305 の段階 4）。
                        //    **画面のサインインと同じ数え**（ASP.NET Identity のロックアウト）。
                        //    **応答は誤パスワードと同じ `invalid_grant`**（RFC 6749 §5.2。#443）
                        //    （**断っていること自体を教えない**）。
                        if (CmnEndpoints.IsUserLockedOut(user))
                        {
                            Logging.MyAuthenticationFailureTrace(Logging.AuthMethod.Ropc,
                                Logging.AuthFailureReason.LockedOut, user.Id, user.UserName, null, client_id); // #654

                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                            err.Add(OAuth2AndOIDCConst.error_description,
                                ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.access_denied)));

                            return false;
                        }

                        // ユーザーが見つかった場合。
                        //  **STS 専用モードでは、外のストアで確かめる**（影の行はハッシュを持たない。#595）。
                        PasswordVerificationResult pvRet;

                        if (OnlySts.STSOnly_P)
                        {
                            pvRet = ExternalUserDirectory.CheckPassword(user, password)
                                ? PasswordVerificationResult.Success : PasswordVerificationResult.Failed;
                        }
                        else
                        {
#if NETFX
                            pvRet = (new CustomPasswordHasher()).VerifyHashedPassword(user.PasswordHash, password);
#else
                            pvRet = (new CustomPasswordHasher<ApplicationUser>()).VerifyHashedPassword(user, user.PasswordHash, password);
#endif
                        }
                        //  **古い形のハッシュ（`SuccessRehashNeeded`）も成功**（#575）。
                        //    **`HasFlag(Success)` は `SuccessRehashNeeded`（= 2）を含まない**ので、比べ方を変えた。
                        if (pvRet == PasswordVerificationResult.Success
                            || pvRet == PasswordVerificationResult.SuccessRehashNeeded)
                        {
                            //  **古い形なら、今の形（PBKDF2）に置き換える**（#575）。
                            if (pvRet == PasswordVerificationResult.SuccessRehashNeeded)
                            {
                                CmnEndpoints.ReplaceUserPasswordHash(user, password);
                            }

                            //  **成功したので、数えた分は消す**（#305 の段階 4）。
                            CmnEndpoints.ResetUserAccessFailed(user);

                            //  **2FA を有効にした利用者と、2FA を求める利用者（`RequireTwoFactorFor`）は断る**（#569。OWASP ASVS 5.0.0 6.3.3）。
                            //    **ROPC は 2FA を行えない**ので、以前は、2FA を有効にした利用者にも、パスワードだけでトークンを出していた。
                            //    **応答は誤パスワードと同じ `invalid_grant`**（#443。理由はログに書く）。
                            //    **パスワードが合ったときだけ見る**（合わない要求に、2FA の有無を教えない）。
                            if (user.TwoFactorEnabled
                                || TwoFactorRequirement.AppliesTo(CmnUserStore.GetRoles(user)))
                            {
                                Logging.MyOperationTrace(string.Format(
                                    "{0}({1}) was refused in the 'resource owner password credentials flow' by {2}, because the two-factor authentication is enabled or required.",
                                    user.Id, user.UserName, client_id));

                                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                                err.Add(OAuth2AndOIDCConst.error_description,
                                    ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.access_denied)));

                                return false;
                            }

                            //  **メアドが未確認の利用者は断る**（#642）。**画面のサインインは、未確認の利用者を入れない**（確認のメールを送り直す）。
                            //    **未確認の利用者は、メアドの持ち主が作ったとは限らない**（サインアップは、確認の前にパスワードを決めさせる）ので、
                            //    ROPC だけが入れると、画面と強さがそろわない。
                            //    **応答は誤パスワードと同じ `invalid_grant`**（#443。理由はログに書く）。**パスワードが合ったときだけ見る。**
                            if (!user.EmailConfirmed)
                            {
                                Logging.MyOperationTrace(string.Format(
                                    "{0}({1}) was refused in the 'resource owner password credentials flow' by {2}, because the e-mail address is not confirmed.",
                                    user.Id, user.UserName, client_id));

                                Logging.MyAuthenticationFailureTrace(Logging.AuthMethod.Ropc,
                                    Logging.AuthFailureReason.EmailNotConfirmed, user.Id, user.UserName, null, client_id); // #654

                                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                                err.Add(OAuth2AndOIDCConst.error_description,
                                    ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.access_denied)));

                                return false;
                            }

                            //  **ID 連携だけでサインインさせるドメインの利用者は断る**（#639。上流の行の `email_domains`）。
                            //    **ROPC は ID 連携を伴わない**ので、上流の側の認証（2FA・無効化）を、下流のパスワードで越えさせない。
                            //    **応答は誤パスワードと同じ `invalid_grant`**（#443。理由はログに書く）。**パスワードが合ったときだけ見る。**
                            if (!AccountLink.MaySignInWithoutIdFederation(user.Email))
                            {
                                Logging.MyOperationTrace(string.Format(
                                    "{0}({1}) was refused in the 'resource owner password credentials flow' by {2}, because the domain of the e-mail address signs in only by an ID federation. (email_domains)",
                                    user.Id, user.UserName, client_id));

                                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                                err.Add(OAuth2AndOIDCConst.error_description,
                                    ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.access_denied)));

                                return false;
                            }

                            // ClaimsIdentityにClaimを追加する。
                            ClaimsIdentity identity = new ClaimsIdentity(OAuth2AndOIDCConst.Bearer);

                            // Name Claimを追加
                            identity.AddClaim(new Claim(ClaimTypes.Name, user.UserName));

                            // scopes_supported に無いスコープと、クライアントに許されていないスコープは発行しない（#198）
                            //   **`scope` は省略できる**（RFC 6749 §4.3.2。#294 で null を受けるようにした）。
                            List<string> issuedScopes = new List<string>(
                                Helper.FilterSupportedScopes((scopes ?? "").Split(' '), client_id));

                            //  **クライアント登録の管理 API 専用のトークンは、scope も期限も絞る**
                            //    （#307 の段階 1）。
                            //
                            //  **他の scope と混ぜない** — **登録を作れる権限を持ったトークンが、**
                            //    **利用者の属性を読む用途でも使い回されると、寿命を短くした意味が薄れる。**
                            //    **要求に `client_registration` が入っていたら、それ 1 本のトークンにする。**
                            //
                            //  **この scope は、登録に明記したクライアントにしか付かない**
                            //    （`Helper.FilterSupportedScopes`）。
                            TimeSpan expires = Config.OAuth2AccessTokenExpireTimeSpanFromMinutes;

                            if (issuedScopes.Contains(Const.ScopeClientRegistration))
                            {
                                issuedScopes = new List<string>() { Const.ScopeClientRegistration };
                                expires = Config.DcrAccessTokenExpireTimeSpanFromSeconds;
                            }

                            // ClaimsIdentityに、その他、所定のClaimを追加する。
                            identity = Helper.AddClaim(identity, client_id, issuedScopes, null, "");

                            // access_token
                            string access_token = CmnAccessToken.CreateFromClaims(
                            	client_id, identity.Name, identity.Claims,
                                DateTimeOffset.Now.Add(expires),
                                // **登録された署名 alg で署名する**（#129 の段階 2）
                                Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id),
                                // **DPoP の鍵に縛る**（#311 の段階 1）
                                jkt,
                                // **証明書に縛る**（#346。`tls_client_auth` で認証したか、必須にした登録のときだけ x509 が在る。必須にしていない登録で DPoP の証明が在れば無い。#423）
                                x509);

                            // オペレーション・トレース・ログ出力
                            string name = Helper.GetInstance().GetClientName(client_id);
                            Logging.MyOperationTrace(string.Format(
                                "{0}({1}) passed the 'resource owner password credentials flow' by {2}({3}).",
                                user.Id, user.UserName, // User Account
                                client_id, name));      // Client Account

                            // **`expires_in` は、実際に付けた期限で返す**（#294。専用 scope のトークンは短い）。
                            ret = CmnEndpoints.CreateAccessTokenResponse(
                                client_id, access_token, "", jwkString, jkt, expires);
                            return true;
                        }
                        else
                        {
                            //  **失敗を 1 回数える**（#305 の段階 4）。
                            //    **上限に達したら、一定時間断る。**
                            bool lockoutStarted = CmnEndpoints.RecordUserAccessFailed(user);

                            //  **認証の失敗を残す**（OWASP ASVS 5.0.0 16.3.1。#654。以前は残さなかった）
                            Logging.MyAuthenticationFailureTrace(Logging.AuthMethod.Ropc,
                                lockoutStarted ? Logging.AuthFailureReason.LockoutStarted : Logging.AuthFailureReason.WrongPassword,
                                user.Id, user.UserName, null, client_id);

                            // パスワードが一致しない場合（RFC 6749 §5.2 の invalid_grant。#443）。
                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                            err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.access_denied)));
                        }
                    }
                    else
                    {
                        // ユーザーが見つからない場合。
                        //   **パスワードの照合と同じだけ時間を掛ける**（#294）。
                        //   **掛けないと、応答の速さで利用者が居るかどうかが分かる**（応答の文面は揃えてある。TC-4.2）。
                        CmnEndpoints.VerifyDummyPassword(password);

                        Logging.MyAuthenticationFailureTrace(Logging.AuthMethod.Ropc,
                            Logging.AuthFailureReason.UnknownUser, null, null, username, client_id); // #654

                        //   **応答も、パスワードの誤りと同じ `invalid_grant`**（RFC 6749 §5.2。#443）。
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.access_denied)));
                    }

                    #endregion
                }
                else
                {
                    // クライアント認証エラー（Credential不正
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                    err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                }
            }
            else
            {
                // サポートされていない
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unsupported_grant_type);
                err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.EnableResourceOwnerCredentialsGrantType)));
            }

            return false;
        }

        /// <summary>照合に使うだけの、誰のものでもないハッシュ（#294）</summary>
        /// <remarks>**最初に要るときに 1 回だけ作る**（ストレッチを掛けるので安くない）。</remarks>
        private static readonly Lazy<string> DummyPasswordHash = new Lazy<string>(() =>
#if NETFX
            (new CustomPasswordHasher()).HashPassword(Guid.NewGuid().ToString("N")));
#else
            (new CustomPasswordHasher<ApplicationUser>()).HashPassword(null, Guid.NewGuid().ToString("N")));
#endif

        /// <summary>利用者が居ないときにも、パスワードの照合と同じだけ時間を掛ける（#294）</summary>
        /// <param name="password">送られてきたパスワード</param>
        /// <remarks>
        /// **結果は使わない。** **応答の速さで「利用者が居るか」を分からせないため**だけに照合する。
        /// </remarks>
        private static void VerifyDummyPassword(string password)
        {
#if NETFX
            (new CustomPasswordHasher()).VerifyHashedPassword(
                CmnEndpoints.DummyPasswordHash.Value, password ?? "");
#else
            (new CustomPasswordHasher<ApplicationUser>()).VerifyHashedPassword(
                null, CmnEndpoints.DummyPasswordHash.Value, password ?? "");
#endif
        }

        #endregion

        #region GrantClientCredentials

        /// <summary>
        /// GrantClientCredentials
        /// Client Credentialsグラント種別
        /// </summary>
        /// <param name="grant_type">string</param>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="dPoPProof">DPoP の証明（#311 の段階 1。無ければ空）</param>
        /// <param name="scopes">string</param>
        /// <param name="ret">Dictionary(string, object)（**`expires_in` は数値**。#353）</param>
        /// <param name="err">Dictionary(string, string)</param>
        /// <returns>成否</returns>
        public static bool GrantClientCredentials(
            string grant_type, string client_id, string client_secret, string clientAssertion,
            X509Certificate2 x509, string dPoPProof,
            string scopes, out Dictionary<string, object> ret, out Dictionary<string, string> err)
        {
            ret = null;

            string jwkString = "";
            err = new Dictionary<string, string>();

            //  **DPoP の証明が在れば検証する**（#311 の段階 1）。
            //    **ここで見るのは、code を使う前**である — **断った後に retry できるように。**
            if (!CmnEndpoints.CheckDPoP(dPoPProof, out string jkt, err))
            {
                return false;
            }

            //  **提示された証明書を取っておく**（#346）。**クライアント認証は、証明書で認証しなかったとき x509 を null にする**ので、
            //    **送信者の拘束を必須にした登録では、こちらで縛る**（`CheckSenderConstraint`）。
            X509Certificate2 presentedX509 = x509;

            //  **動的登録のための細い道**（#307 の段階 5-b）。
            //    **`EnableClientCredentialsGrantType` が false でも、
            //    専用 scope（`client_registration`）を要求したときだけ通す。**
            //
            //  **なぜ分けるか** : **「CI から登録を作りたい」だけなのに、
            //    `client_credentials` を配備全体で開けさせるのは広すぎる**
            //    （**この経路は利用者の居ないトークンを出す**）。
            //
            //  **要求の scope で判断する**（**発行の段で、実際に出る scope をもう一度見る**）。
            bool dcrOnly = !Config.EnableClientCredentialsGrantType
                && Config.EnableDynamicClientRegistration
                && (scopes ?? "").Split(new char[] { ' ' },
                        StringSplitOptions.RemoveEmptyEntries)
                    .Contains(Const.ScopeClientRegistration);

            if (Config.EnableClientCredentialsGrantType || dcrOnly)
            {
                #region 認証

                bool authned = false;
                ClientModePolicy.Proof proof = ClientModePolicy.Proof.None; // 何を証明したか（#224）
                if (grant_type.ToLower() == OAuth2AndOIDCConst.ClientCredentialsGrantType)
                {
                    // client_secret / mTLS / private_key_jwt（#239）
                    authned = CmnEndpoints.ClientAuthentication(
                        client_id, client_secret, clientAssertion,
                        ref x509, out client_id, out proof);
                }

                #endregion

                //  **送信者の拘束を必須にした登録なら、DPoP の証明・クライアント証明書の無い要求を断る**（#346）。
                //    **消費する前に断る**（断られた後に、同じ値でやり直せるように）。
                if (authned && !CmnEndpoints.CheckSenderConstraint(client_id, presentedX509, ref x509, jkt, err,
                    ClientModePolicy.Flow.ClientCredentials, proof))
                {
                    return false;
                }

                if (authned)
                {
                    #region CheckClientMode

                    // このフローが認められるか？
                    if (CmnEndpoints.CheckClientMode(client_id,
                        ClientModePolicy.Flow.ClientCredentials, proof,
                        out OAuth2AndOIDCEnum.ClientMode _, out jwkString, out err))
                    {
                        // 継続可
                    }
                    else
                    {
                        // 継続不可
                        // err設定済み
                        return false;
                    }

                    #endregion

                    #region 発行

                    // client_idに対応するsubを取得する。
                    string sub = Helper.GetInstance().GetClientName(client_id);

                    // ClaimsIdentityにClaimを追加する。
                    ClaimsIdentity identity = new ClaimsIdentity(OAuth2AndOIDCConst.Bearer);

                    // ClaimsIdentityに、その他、所定のClaimを追加する。
                    identity.AddClaim(new Claim(ClaimTypes.Name, sub));

                    // scopes_supported に無いスコープと、クライアントに許されていないスコープは発行しない（#198）
                    //   **`scope` は省略できる**（RFC 6749 §4.4.2。#294 で null を受けるようにした）。
                    List<string> issuedScopes = new List<string>(
                        Helper.FilterSupportedScopes((scopes ?? "").Split(' '), client_id));

                    //  **クライアント登録の管理 API 専用のトークンは、scope も期限も絞る**
                    //    （#307 の段階 5-b。**ROPC と同じ規則**。段階 1）。
                    //
                    //  **他の scope と混ぜない** — **登録を作れる権限を持ったトークンを、
                    //    他の用途でも使い回されると、寿命を短くした意味が薄れる。**
                    //
                    //  **この scope は、登録に明記したクライアントにしか付かない**
                    //    （`Helper.FilterSupportedScopes`）。
                    TimeSpan expires = Config.OAuth2AccessTokenExpireTimeSpanFromMinutes;

                    if (issuedScopes.Contains(Const.ScopeClientRegistration))
                    {
                        issuedScopes = new List<string>() { Const.ScopeClientRegistration };
                        expires = Config.DcrAccessTokenExpireTimeSpanFromSeconds;
                    }
                    else if (dcrOnly)
                    {
                        //  **この経路を開けたのは、専用 scope のためだけ**である。
                        //    **その scope が出ないなら、グラントを開けていないのと同じ**に倒す
                        //    （**クライアントに `client_registration` を登録していないとき**）。
                        //    **断り方を変えない** — **「scope を持っているか」を外から探らせない。**
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unsupported_grant_type);
                        err.Add(OAuth2AndOIDCConst.error_description,
                            ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.EnableClientCredentialsGrantType)));
                        return false;
                    }

                    identity = Helper.AddClaim(identity, client_id, issuedScopes, null, "");

                    // access_token
                    //   **利用者名を渡さない**（S3。#294）。**sub はクライアント（ClientName）になる。**
                    //   **以前は ClientName と同じ名前の利用者を引き、居ればその利用者の sub にしていた。**
                    //   **ClientName はラベル**（登録の時点の所有者の利用者名）なので、
                    //   **名前を付け替えた後に同じ名前を取った別の利用者に、トークンが結び付いた。**
                    //   **資源所有者の居ないトークン**（RFC 6749 §4.4）である。所有者が要る口は OwnerUserId から引く。
                    string access_token = CmnAccessToken.CreateFromClaims(
                        client_id, "", identity.Claims,
                        DateTimeOffset.Now.Add(expires),
                        // **登録された署名 alg で署名する**（#129 の段階 2）
                        Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id),
                        // **DPoP の鍵に縛る**（#311 の段階 1）
                        jkt,
                        // **証明書に縛る**（#346。`tls_client_auth` で認証したか、必須にした登録のときだけ x509 が在る。必須にしていない登録で DPoP の証明が在れば無い。#423）
                        x509);

                    // オペレーション・トレース・ログ出力
                    Logging.MyOperationTrace(string.Format(
                        "Passed the 'client credentials flow' by {0}({1}).",
                        client_id, sub)); // Client Account

                    // **`expires_in` は、実際に付けた期限で返す**（#294。専用 scope のトークンは短い）。
                    ret = CmnEndpoints.CreateAccessTokenResponse(
                        client_id, access_token, "", jwkString, jkt, expires);
                    return true;

                    #endregion
                }
                else
                {
                    // クライアント認証エラー（Credential不正
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                    err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                }
            }
            else
            {
                // サポートされていない
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unsupported_grant_type);
                err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.EnableClientCredentialsGrantType)));
            }

            return false;
        }

        #endregion

        #region GrantJwtBearerTokenCredentials

        /// <summary>
        /// GrantJwtBearerTokenCredentials
        /// Authorization Codeグラント種別
        /// </summary>
        /// <param name="grant_type">string</param>
        /// <param name="assertion">string</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="scope">string（トークン要求の scope。RFC 7521 4.1 / RFC 7523 2.1）</param>
        /// <param name="dPoPProof">DPoP の証明（#311 の段階 1。無ければ空）</param>
        /// <param name="ret">Dictionary(string, object)（**`expires_in` は数値**。#353）</param>
        /// <param name="err">Dictionary(string, string)</param>
        /// <returns>成否</returns>
        public static bool GrantJwtBearerTokenCredentials(
            string grant_type, string assertion, X509Certificate2 x509, string dPoPProof,
            string scope,
            out Dictionary<string, object> ret, out Dictionary<string, string> err)
        {
            ret = null;

            string jwkString = "";
            err = new Dictionary<string, string>();

            //  **DPoP の証明が在れば検証する**（#311 の段階 1）。
            //    **ここで見るのは、code を使う前**である — **断った後に retry できるように。**
            if (!CmnEndpoints.CheckDPoP(dPoPProof, out string jkt, err))
            {
                return false;
            }

            //  **提示された証明書を取っておく**（#346）。**クライアント認証は、証明書で認証しなかったとき x509 を null にする**ので、
            //    **送信者の拘束を必須にした登録では、こちらで縛る**（`CheckSenderConstraint`）。
            X509Certificate2 presentedX509 = x509;

            if (Config.EnableJwtBearerTokenFlowGrantType &&
                grant_type.ToLower() == OAuth2AndOIDCConst.JwtBearerTokenFlowGrantType)
            {
                //  **外から来た値なので、読めなくても例外にしない**（#241 と同じ方針。#294）。
                //    **以前は `Split('.')[1]`・`dic[iss]`・未登録の鍵の復号で 500 になっていた。**
                JObject assertionPayload =
                    string.IsNullOrEmpty(assertion) ? null : JwtReader.TryReadPayload(assertion);

                string assertionIss = JwtUtil.StringClaimOf(assertionPayload, OAuth2AndOIDCConst.iss);

                //  **検証鍵の候補は、列の RSA・EC の鍵と `jwks_uri` の鍵のうち、ヘッダの alg に合うもの**（#410）。
                //    **alg は `JwtBearerSigningAlgs`（RS256・PS256・ES256。`client_assertion` と同じ）。**
                //    **以前は列の RSA の鍵だけで RS256 だけを受け、`jwks_uri` の鍵を使わなかった**（#294 で alg の名乗りだけを揃えていた）。
                List<JWS> verifyingJws = CmnEndpoints.JwtBearerVerifyingJws(assertionIss, assertion);

                if (verifyingJws.Count != 0)
                {
                    //  **読めない形（配列の aud など）でも例外にしない**（#294。OpenTouryo#654 の版は false を返す。登録の鍵が壊れていても `TryVerifyJwtBearerAssertion` が拾う）。
                    //    scope は、要求に無ければ assertion の値を使う（下）ので、ここで読んでおく。
                    //    **iss・aud も Open棟梁 が照合する**（OpenTouryo#654。#336）。
                    //    **sub は、ここでは照合しない**（在ることは Open棟梁 が見る）。**値は、下で `client_id`（= iss）と照らす**（#553）。
                    //    **候補を順に試し、どれかで検証できれば通す**（#410。ヘッダの alg と鍵の種類が食い違う鍵は、候補に入らない。RFC 8725 §3.1）。
                    if (CmnEndpoints.TryVerifyJwtBearerAssertion(assertion, verifyingJws, assertionIss))
                    {
                        string iss = assertionIss;

                        string scopes = JwtUtil.StringClaimOf(assertionPayload, OAuth2AndOIDCConst.scope);

                        // aud 検証
                        //   **トークン エンドポイントの URL か issuer**（RFC 7523 §3・RFC 10070 §4 の 1。#294・#398）。配列は受けない（`IsAssertionAudience`）。
                        //   **クライアント認証（issuer だけ）とは分けてある**（`JwtBearerAudiences`。#398）。
                        if (CmnEndpoints.IsAssertionAudience(assertionPayload))
                        {
                            //  **sub は `client_id`（= iss）だけを受ける**（RFC 7523 §3 の 2.B・RFC 8725 §3.8。#553）。
                            //    **MPAS はこのグラントを、クライアント自身の資格として扱う**（出すトークンの sub はクライアント。利用者を名乗る形は無い）。
                            //    **以前は sub を何とも照らさず、どんな値でもトークンを出した**（RFC 8725 §3.8 は、主体に当たらない sub を断ることを求める）。
                            //    **RFC 7523 §3.1 に従い `invalid_grant` で断る。** 証明書の縛り・DPoP の記録（`CheckSenderConstraint`）より前に断る。
                            string assertionSub = JwtUtil.StringClaimOf(assertionPayload, OAuth2AndOIDCConst.sub);

                            if (!string.Equals(assertionSub, iss, StringComparison.Ordinal))
                            {
                                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                                err.Add(OAuth2AndOIDCConst.error_description, "The sub of the assertion must be the client_id.");
                                return false;
                            }

                            //  **このグラントはクライアント認証を通らない**（assertion が資格）ので、
                            //    **提示された証明書の Subject は確かめていない。** **`tls_client_auth` の登録でも、ここでは縛らない**（#346）。
                            //    **縛るのは、証明書を必須にした登録だけ**（下の `CheckSenderConstraint` が、提示された証明書に戻す。
                            //    **縛る相手は提示した本人**なので、Subject を確かめなくても、持ち主の証明にはなる）。
                            x509 = null;

                            //  **送信者の拘束を必須にした登録なら、証明の無い要求を断る**（#346）。
                            if (!CmnEndpoints.CheckSenderConstraint(iss, presentedX509, ref x509, jkt, err,
                                ClientModePolicy.Flow.JwtBearer, ClientModePolicy.Proof.None))
                            {
                                return false;
                            }

                            // このフローが認められるか？
                            if (CmnEndpoints.CheckClientMode(iss,
                                ClientModePolicy.Flow.JwtBearer, ClientModePolicy.Proof.None,
                                out OAuth2AndOIDCEnum.ClientMode _, out jwkString, out err))
                            {
                                //  **assertion を、`jti` が在れば 1 回だけ使わせる**（`client_assertion` と同じ記録。RFC 8725 §2.8。#550）。
                                //    **以前は記録を見ず、クライアント認証に使った `client_assertion` も、`exp` まで何度でも受けた。**
                                //    **ほかのすべての確かめを終えてから記録する**（断る要求で `jti` を使い済みにしない）。
                                //  **寿命は 60 分まで**（RFC 7523 §3 の MAY。#626）。**`jti` の有無によらず、記録の前に断る。**
                                if (!CmnEndpoints.IsJwtBearerAssertionWithinLifetime(assertion))
                                {
                                    Logging.MyOperationTrace(string.Format(
                                        "The jwt bearer assertion of {0} was refused. (The assertion expires too far in the future)", iss));
                                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                                    err.Add(OAuth2AndOIDCConst.error_description, "The assertion expires too far in the future.");
                                    return false;
                                }

                                if (!CmnEndpoints.TryUseJwtBearerAssertionOnce(assertion, iss))
                                {
                                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                                    err.Add(OAuth2AndOIDCConst.error_description, "The assertion was already used, or its jti is not a string.");
                                    return false;
                                }

                                // JwtTokenを作る

                                // issに対応するsubを取得する。
                                string sub = Helper.GetInstance().GetClientName(iss);

                                // ClaimsIdentityにClaimを追加する。
                                ClaimsIdentity identity = new ClaimsIdentity(OAuth2AndOIDCConst.Bearer);

                                // ClaimsIdentityに、その他、所定のClaimを追加する。
                                identity.AddClaim(new Claim(ClaimTypes.Name, sub));
                                // **scope は、トークン要求のパラメタが優先**
                                //   （RFC 7521 4.1 / RFC 7523 2.1。#218）。
                                //   要求に無ければ、これまでどおり assertion の値を使う
                                //   （要求に scope を付けていない利用者を壊さないため）。
                                //   **どちらにも無ければ空**（#294。以前は null の `Split` で 500 だった）。
                                string requested = (string.IsNullOrEmpty(scope) ? scopes : scope) ?? "";

                                // scopes_supported に無いスコープと、クライアントに許されていないスコープは発行しない（#198）
                                identity = Helper.AddClaim(identity, iss, Helper.FilterSupportedScopes(requested.Split(' '), iss), null, "");

                                // access_token
                                //   **利用者名を渡さない**（S3。#294。client_credentials と同じ理由）。
                                string access_token = CmnAccessToken.CreateFromClaims(
                                    iss, "", identity.Claims,
                                    DateTimeOffset.Now.Add(Config.OAuth2AccessTokenExpireTimeSpanFromMinutes),
                                    // **登録された署名 alg で署名する**（#129 の段階 2。client_id は iss）
                                    Helper.GetInstance().GetIdTokenSignedResponseAlg(iss),
                                    // **DPoP の鍵に縛る**（#311 の段階 1）
                                    jkt,
                                    // **証明書に縛る**（#346。証明書を必須にした登録のときだけ x509 が在る。必須にしていない登録で DPoP の証明が在れば無い。#423）
                                    x509);

                                // オペレーション・トレース・ログ出力
                                Logging.MyOperationTrace(string.Format(
                                    "Passed the 'jwt bearer token flow' by {0}({1}).", iss, sub)); // Client Account

                                ret = CmnEndpoints.CreateAccessTokenResponse(
                                    iss, access_token, "", jwkString, jkt);
                                return true;
                            }
                            else
                            {
                                // 設定済み
                            }
                        }
                        else
                        {
                            // クライアント認証エラー（Credential（aud）不正
                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                            err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                        }
                    }
                    else
                    {
                        // クライアント認証エラー（Credential（署名）不正
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                        err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                    }
                }
                else
                {
                    // クライアント認証エラー（Credential（iss or pubKey）不正
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                    err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential or pubkey is not set.");
                }
            }
            else if (!Config.EnableJwtBearerTokenFlowGrantType)
            {
                // サポートされていない
                //   **以前は error を入れずに返していた**（#294。応答の `error` が空だった）。
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unsupported_grant_type);
                err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.EnableJwtBearerTokenFlowGrantType)));
            }

            return false;
        }

        #endregion

        #region GrantDeviceAuthZ

        /// <summary>GrantDeviceAuthZ（OAuth 2.0 Device Authorization Grant）</summary>
        /// <param name="grant_type">string</param>
        /// <param name="client_id">string</param>
        /// <param name="device_code">string</param>
        /// <param name="dPoPProof">DPoP の証明（#311 の段階 1。無ければ空）</param>
        /// <param name="ret">Dictionary(string, object)（**`expires_in` は数値**。#353）</param>
        /// <param name="err">Dictionary(string, string)</param>
        /// <returns>成否</returns>
        public static bool GrantDeviceAuthZ(
            string grant_type, string client_id, string client_secret, string clientAssertion,
            X509Certificate2 x509, string dPoPProof, string device_code,
            out Dictionary<string, object> ret, out Dictionary<string, string> err)
        {
            ret = null;
            err = new Dictionary<string, string>();

            //  **DPoP の証明が在れば検証する**（#311 の段階 1）。
            //    **ここで見るのは、code を使う前**である — **断った後に retry できるように。**
            if (!CmnEndpoints.CheckDPoP(dPoPProof, out string jkt, err))
            {
                return false;
            }

            //  **提示された証明書を取っておく**（#346）。**クライアント認証は、証明書で認証しなかったとき x509 を null にする**ので、
            //    **送信者の拘束を必須にした登録では、こちらで縛る**（`CheckSenderConstraint`）。
            X509Certificate2 presentedX509 = x509;

            if (Config.EnableDeviceAuthZGrantType)
            {
                #region 認証

                // RFC 8628 3.4 : コンフィデンシャル クライアントは認証する（#193）。
                // ※ device_codeとclient_idの紐付けは、この先の
                //    AuthorizationCodeProvider.Receive(code, client_id, "")で確認される。
                //  **`client_assertion`（private_key_jwt）も受ける**（#294）。**client_id は認証できたもの**を使う。
                if (!CmnEndpoints.DeviceAuthZClientAuthentication(
                    client_id, client_secret, clientAssertion, ref x509, out client_id,
                    out bool confidential))
                {
                    // クライアント認証エラー（Credential不正
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                    err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                    return false;
                }

                // **登録種別で、このグラントを許すか。** 許すのは normal と device だけ。
                //   fapi1 / fapi2 / fapi_ciba の登録は、このグラントでは発行しない。
                //   RFC 6749 5.2 : 認証済みのクライアントに許されていないグラントは unauthorized_client。
                if (!CmnEndpoints.IsDeviceAuthZAllowed(client_id))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);
                    err.Add(OAuth2AndOIDCConst.error_description,
                        "This client is not allowed to use the device authorization grant.");
                    return false;
                }

                //  **証明書で縛るのは、`tls_client_auth` の登録のときだけ**（#346。認証で Subject を確かめたもの）。
                //    **パブリック クライアントの経路は、提示された証明書をそのまま残している**（認証を通らない）ので、ここで絞る。
                //    **以前は、どの登録でも縛っていなかった**（下の `ProtectFromPayload` に null を渡していた）。
                if (Helper.GetInstance().GetTokenEndpointAuthMethod(client_id)
                    != OAuth2AndOIDCEnum.AuthMethods.tls_client_auth.ToStringByEmit())
                {
                    x509 = null;
                }

                //  **送信者の拘束を必須にした登録なら、証明の無い要求を断る**（#346）。
                //    **device_code を消費する前に断る。**
                if (!CmnEndpoints.CheckSenderConstraint(client_id, presentedX509, ref x509, jkt, err,
                    ClientModePolicy.Flow.DeviceAuthZ, ClientModePolicy.Proof.None))
                {
                    return false;
                }

                #endregion

                #region 発行

                // Tokenレスポンスを生成する。
                string code = "";
                OAuth2AndOIDCEnum.DeviceAuthZState deviceState = OAuth2AndOIDCEnum.DeviceAuthZState.not_found;

                // device_code は必須（RFC 8628 §3.4）。無ければ invalid_request（#199）。
                if (string.IsNullOrEmpty(device_code))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                    err.Add(OAuth2AndOIDCConst.error_description, "device_code is required.");
                    return false;
                }

                //  **device_code を出したクライアントと違えば、状態によらず invalid_grant**（RFC 6749 §5.2。#387）。
                //    `ReceiveTokenReq` が、記録に触れずに `not_found` を返す（下で invalid_grant）。
                if (DeviceAuthZProvider.ReceiveTokenReq(device_code, client_id, out code, out deviceState))
                {
                    // = OAuth2AndOIDCEnum.CibaState.access_permitted
                    // Tokenレスポンス（正常）
                    string tokenPayload = AuthorizationCodeProvider.Receive(code, client_id, "");

                    // codeが不正（別Clientのものなど）ならpayloadは空になる（#185）。
                    if (string.IsNullOrEmpty(tokenPayload))
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "Invalid device_code.");
                        return false;
                    }

                    // access_token
                    //   **クレームは、登録された種別で書く**（#220 と同じ。#294）。
                    //   **以前は device を固定で書いていた**ので、normal の登録のトークンも device を名乗った。
                    //   （`IsDeviceAuthZAllowed` が normal / device だけを通しているので、読めなければ device に倒す）
                    if (!ClientModePolicy.TryParse(
                        Helper.GetInstance().GetClientMode(client_id), out OAuth2AndOIDCEnum.ClientMode deviceClientMode))
                    {
                        deviceClientMode = OAuth2AndOIDCEnum.ClientMode.device;
                    }

                    string access_token = CmnAccessToken.ProtectFromPayload(
                        client_id, tokenPayload,
                        DateTimeOffset.Now.Add(Config.OAuth2AccessTokenExpireTimeSpanFromMinutes),
                        // **証明書に縛る**（#346。`tls_client_auth` の登録か、証明書を必須にした登録のときだけ x509 が在る。必須にしていない登録で DPoP の証明が在れば無い。#423）
                        x509, deviceClientMode, out string aud, out string sub,
                        // **登録された署名 alg で署名する**（#129 の段階 2）
                        Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id),
                        // **DPoP の鍵に縛る**（#311 の段階 1）
                        jkt);

                    // Client認証のclient_idとToken類のaudをチェック
                    if (client_id != aud)
                    {
                        err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                        err.Add(OAuth2AndOIDCConst.error_description, "The device_code was not issued to this client.");
                        return false;
                    }

                    // refresh_token
                    // **登録種別で refresh_token の経路を使えないなら、発行しない**（#224 の段階 2）。
                    //   **device の登録にも発行する**（#634。以前は refresh_token の経路が normal だけで、device の登録には発行しなかった）。
                    //   **登録で `refresh_token` を申告していないクライアントにも、発行しない**
                    //     （RFC 7591 §2 の `grant_types`。#307 の段階 1。**登録が無ければ絞らない**）。
                    string refresh_token = "";
                    if (Config.EnableRefreshToken
                        && ClientModePolicy.MayUse(
                            Helper.GetInstance().GetClientMode(client_id), ClientModePolicy.Flow.RefreshToken)
                        && CmnEndpoints.CheckClientGrantType(client_id, ClientModePolicy.Flow.RefreshToken))
                    {
                        // **この経路でも、公開クライアントなら refresh_token も縛る**（#311 の段階 4）。
                        //   **デバイスの経路に `dpop_jkt` は無い**（認可要求がブラウザを通らない）が、
                        //   **`/token` で証明を受けていれば、access_token は縛られている** —
                        //   **refresh_token だけ縛られないのは、穴になる。**
                        //   **秘密を持つクライアント（認証した要求）は縛らない**（RFC 9449 §5。#367）。
                        // **利用者の SecurityStamp も書く**（#294。更新のときに照合する）。
                        refresh_token = RefreshTokenProvider.Create(
                            CmnEndpoints.BindUserOfRefreshToken(client_id, sub,
                                CmnAccessToken.BindJkt(tokenPayload, confidential ? "" : jkt)));
                    }

                    // オペレーション・トレース・ログ出力
                    string name = Helper.GetInstance().GetClientName(client_id);
                    Logging.MyOperationTrace(string.Format(
                        "{0}({1}) passed the 'Device Authorization Grant' by {2}({3}).",
                        client_id, name,                                         // Client Account
                        PPIDExtension.GetUserNameFromSub(client_id, sub), sub)); // User Account (PPID化により...)

                    // **作った refresh_token を返す**（#294）。
                    //   **以前は作って保存するだけで、応答に入れていなかった**（使われない行が溜まっていた）。
                    ret = CmnEndpoints.CreateAccessTokenResponse(client_id, access_token, refresh_token, "", jkt);

                    return true;
                }
                else
                {
                    // ≠ OAuth2AndOIDCEnum.DeviceAuthZState.access_permitted
                    // Tokenレスポンス（異常）
                    switch (deviceState)
                    {
                        case OAuth2AndOIDCEnum.DeviceAuthZState.authorization_pending:
                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCEnum.DeviceAuthZState.authorization_pending.ToStringByEmit());
                            break;

                        case OAuth2AndOIDCEnum.DeviceAuthZState.slow_down:

                            //  **速すぎるポーリング**（#305 の段階 1。RFC 8628 §3.5）。
                            //    **まだ承認されていない**（pending と同じ状態）が、
                            //    **間隔を伸ばさせる**ために別の値を返す
                            //    （クライアントは interval を 5 秒伸ばす）。
                            //    **判定は `DeviceAuthZProvider`**（`LastPolledAt` を見る）。
                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCEnum.DeviceAuthZState.slow_down.ToStringByEmit());
                            break;

                        case OAuth2AndOIDCEnum.DeviceAuthZState.access_denied:
                        case OAuth2AndOIDCEnum.DeviceAuthZState.expired_token:
                            // RFC 8628 §3.5 の値そのもの
                            err.Add(OAuth2AndOIDCConst.error, deviceState.ToStringByEmit());
                            break;

                        default:
                            // not_found（使用済み・発行していない）/ irregularity_data は仕様外の値。
                            // enum 名をそのまま返さず、RFC 6749 §5.2 の invalid_grant で返す（#199）。
                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                            err.Add(OAuth2AndOIDCConst.error_description, "Invalid device_code.");
                            break;
                    }
                }

                #endregion
                //}
                //else
                //{
                //    // クライアント認証エラー（Credential不正
                //    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                //    err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                //}
            }
            else
            {
                // サポートされていない
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unsupported_grant_type);
                err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.EnableDeviceAuthZGrantType)));
            }

            return false;
        }

        #endregion

        #region GrantCiba

        /// <summary>GrantCiba（CIBA）</summary>
        /// <param name="grant_type">string</param>
        /// <param name="client_id">string</param>
        /// <param name="client_secret">string</param>
        /// <param name="clientAssertion">client_assertion（private_key_jwt。#294）</param>
        /// <param name="x509">X509Certificate2</param>
        /// <param name="auth_req_id">string</param>
        /// <param name="dPoPProof">DPoP の証明（#311 の段階 1。無ければ空）</param>
        /// <param name="ret">Dictionary(string, object)（**`expires_in` は数値**。#353）</param>
        /// <param name="err">Dictionary(string, string)</param>
        /// <returns>成否</returns>
        public static bool GrantCiba(
            string grant_type, string client_id, string client_secret, string clientAssertion,
            X509Certificate2 x509, string dPoPProof, string auth_req_id,
            out Dictionary<string, object> ret, out Dictionary<string, string> err)
        {
            ret = null;

            string jwkString = "";
            err = new Dictionary<string, string>();

            //  **DPoP の証明が在れば検証する**（#311 の段階 1）。
            //    **ここで見るのは、code を使う前**である — **断った後に retry できるように。**
            if (!CmnEndpoints.CheckDPoP(dPoPProof, out string jkt, err))
            {
                return false;
            }

            //  **提示された証明書を取っておく**（#346）。**クライアント認証は、証明書で認証しなかったとき x509 を null にする**ので、
            //    **送信者の拘束を必須にした登録では、こちらで縛る**（`CheckSenderConstraint`）。
            X509Certificate2 presentedX509 = x509;

            if (Config.EnableCibaGrantType)
            {
                #region 認証

                bool authned = false;
                ClientModePolicy.Proof proof = ClientModePolicy.Proof.None; // 何を証明したか（#224）
                if (grant_type.ToLower() == OAuth2AndOIDCConst.CibaGrantType)
                {
                    // client_secret / mTLS / private_key_jwt（#294）
                    //   **以前は `client_assertion` を読んでいなかった。**
                    //   **`/ciba_authz` は受けるのに、ここで断られた**（FAPI-CIBA は private_key_jwt か mTLS を求める）。
                    //   **client_assertion の aud は、issuer とトークン エンドポイントの URL を受ける**（CIBA の流れは以前のまま。
                    //   RFC 10070 は CIBA を直接の対象にしていない。ほかのグラントは issuer だけ。#398）。
                    authned = CmnEndpoints.ClientAuthentication(
                        client_id, client_secret, clientAssertion,
                        Config.OAuth2AuthorizationServerEndpointsRootURI + Config.OAuth2TokenEndpoint,
                        ref x509, out client_id, out proof);
                }

                #endregion

                //  **送信者の拘束を必須にした登録なら、DPoP の証明・クライアント証明書の無い要求を断る**（#346）。
                //    **消費する前に断る**（断られた後に、同じ値でやり直せるように）。
                if (authned && !CmnEndpoints.CheckSenderConstraint(client_id, presentedX509, ref x509, jkt, err,
                    ClientModePolicy.Flow.Ciba, proof))
                {
                    return false;
                }

                if (authned)
                {
                    #region CheckClientMode

                    // このフローが認められるか？（fapi2に設定
                    if (CmnEndpoints.CheckClientMode(client_id,
                        ClientModePolicy.Flow.Ciba, proof,
                        out OAuth2AndOIDCEnum.ClientMode _, out jwkString, out err))
                    {
                        // 継続可
                    }
                    else
                    {
                        // 継続不可
                        // err設定済み
                        return false;
                    }

                    #endregion

                    #region 発行

                    // Tokenレスポンスを生成する。
                    string code = ""; 
                    OAuth2AndOIDCEnum.CibaState cibaState = OAuth2AndOIDCEnum.CibaState.not_found;

                    //  **auth_req_id を出したクライアントと違えば、状態によらず invalid_grant**（CIBA Core 1.0 §11。#387）。
                    //    `ReceiveTokenReq` が、記録に触れずに `not_found` を返す（下の default で invalid_grant）。
                    if (CibaProvider.ReceiveTokenReq(auth_req_id, client_id, out code, out cibaState))
                    {
                        // = OAuth2AndOIDCEnum.CibaState.access_permitted
                        // Tokenレスポンス（正常）
                        string tokenPayload = AuthorizationCodeProvider.Receive(code, client_id, "");

                        // codeが不正（別Clientのものなど）ならpayloadは空になる（#185）。
                        if (string.IsNullOrEmpty(tokenPayload))
                        {
                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                            err.Add(OAuth2AndOIDCConst.error_description, "Invalid auth_req_id.");
                            return false;
                        }

                        // access_token
                        string access_token = CmnAccessToken.ProtectFromPayload(
                            client_id, tokenPayload,
                            DateTimeOffset.Now.Add(Config.OAuth2AccessTokenExpireTimeSpanFromMinutes),
                            x509, OAuth2AndOIDCEnum.ClientMode.fapi_ciba, out string aud, out string sub,
                            JwtConst.ES256,
                            // **DPoP の鍵に縛る**（#311 の段階 1）
                            jkt);

                        // Client認証のclient_idとToken類のaudをチェック
                        if (client_id != aud)
                        {
                            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                            err.Add(OAuth2AndOIDCConst.error_description, "The auth_req_id was not issued to this client.");
                            return false;
                        }

                        #region refresh_token
                        // 発行しないことに。
                        // ・単純に要らんのと、
                        // ・現状、refresh_token使った際、ES256にできない。
                        // ので。

                        //// refresh_token
                        //string refresh_token = "";
                        //if (Config.EnableRefreshToken)
                        //{
                        //    refresh_token = RefreshTokenProvider.Create(tokenPayload);
                        //}
                        #endregion

                        // オペレーション・トレース・ログ出力
                        string name = Helper.GetInstance().GetClientName(client_id);
                        Logging.MyOperationTrace(string.Format(
                            "{0}({1}) passed the 'CIBA flow' by {2}({3}).",
                            client_id, name,                                         // Client Account
                            PPIDExtension.GetUserNameFromSub(client_id, sub), sub)); // User Account (PPID化により...)

                        ret = CmnEndpoints.CreateAccessTokenResponse(client_id, access_token, "", "", jkt);

                        return true;
                    }
                    else
                    {
                        // ≠ OAuth2AndOIDCEnum.CibaState.access_permitted
                        // Tokenレスポンス（異常）
                        switch (cibaState)
                        {
                            case OAuth2AndOIDCEnum.CibaState.authorization_pending:
                                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCEnum.CibaState.authorization_pending.ToStringByEmit());
                                break;

                            case OAuth2AndOIDCEnum.CibaState.slow_down:

                                //  **速すぎるポーリング**（#305 の段階 1。CIBA §11）。
                                //    **判定は `CibaProvider`**（`LastPolledAt` を見る）。
                                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCEnum.CibaState.slow_down.ToStringByEmit());
                                break;

                            case OAuth2AndOIDCEnum.CibaState.access_denied:
                            case OAuth2AndOIDCEnum.CibaState.expired_token:
                                // CIBA Core §11 の値そのもの
                                err.Add(OAuth2AndOIDCConst.error, cibaState.ToStringByEmit());
                                break;

                            default:
                                // not_found（使用済み・発行していない）/ irregularity_data は仕様外の値。
                                // enum 名をそのまま返さず、RFC 6749 §5.2 の invalid_grant で返す（#294。Device は #199 で直した）。
                                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
                                err.Add(OAuth2AndOIDCConst.error_description, "Invalid auth_req_id.");
                                break;
                        }
                    }

                    #endregion
                }
                else
                {
                    // クライアント認証エラー（Credential不正
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                    err.Add(OAuth2AndOIDCConst.error_description, "Invalid credential.");
                }
            }
            else
            {
                // サポートされていない
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unsupported_grant_type);
                err.Add(OAuth2AndOIDCConst.error_description, ErrorDescriptions.Of(nameof(Resources.ApplicationOAuthBearerTokenProvider.EnableCibaGrantType)));
            }

            return false;
        }

        #endregion

        #endregion
    }
}