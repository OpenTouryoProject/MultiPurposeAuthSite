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
//* クラス日本語名  ：CmnEndpoints（ライブラリ）の トークンの発行の共通部品（ロックアウト・CheckClientMode・DPoP・応答）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/29  玄人 幸道         新規（CmnEndpoints.cs から partial に分割。#294）
//*  2026/10/29  玄人 幸道         expires_in を実際の期間で返し、登録の鍵を安全に読む。using を整理した（#294）
//*  2026/10/30  玄人 幸道         refresh_token の利用者が居るか・SecurityStamp が変わっていないかを確かめる口を追加（#294）
//*  2026/11/01  玄人 幸道         登録された鍵・JWT のクレームの読み出しを Util/Sts/JwtUtil から呼ぶ（#321）
//*  2026/11/02  玄人 幸道         ROPC の失敗の数えを、競合したら読み直してやり直す（E-14。#316）
//*  2026/11/09  玄人 幸道         送信者の拘束（DPoP・クライアント証明書）を必須にした登録の判定を追加（#346 の段階 2）
//*  2026/11/10  玄人 幸道         id_token の生成に pfx を渡さないようにした（鍵は SigningKeys から引く。#352）
//*  2026/11/10  玄人 幸道         expires_in を JSON の数値で返すよう、応答の型を Dictionary<string, object> にした（#353）
//*  2026/11/10  玄人 幸道         暗号化した id_token の中の JWS を、登録の alg で署名するよう、client_id を受けるようにした（#355）
//*  2026/11/13  玄人 幸道         登録された authorization_signed_response_alg も、扱える値かを確かめる（#370）
//*  2026/11/23  玄人 幸道         証明書を必須にしていない登録で DPoP の証明が在れば、トークンを証明書に縛らず、DPoP の鍵だけに縛る（RFC 8705 §4・RFC 9449 §1。#423）
//*  2026/11/24  玄人 幸道         fapi2 の登録は、登録の項目によらず、送信者に縛れないトークン要求を断る（FAPI 2.0 Security Profile §5.3.2.1 の 4。#429）
//*  2026/12/08  玄人 幸道         fapi1・fapi_ciba の登録も、登録の項目によらず、送信者に縛れないトークン要求を断るようにした（#499・#502）
//*  2026/12/10  玄人 幸道         id_token を暗号化する RSA の鍵が 2048 ビットより短ければ、その登録の要求を unauthorized_client で断るようにした（#482）
//*  2026/12/16  玄人 幸道         登録の署名の alg は、鍵を設定したものだけ受けるようにした（#571）
//*  2026/12/18  玄人 幸道         ROPC で照合に通った古い形のパスワードのハッシュを、今の形に置き換える ReplaceUserPasswordHash を足した（#575）
//*  2026/12/20  玄人 幸道         出したアクセス トークンの範囲を、scope から読むようにした（#589）
//*  2026/12/20  玄人 幸道         STS 専用モードでも、refresh_token を利用者の SecurityStamp に結び付ける（#595）
//*  2026/12/29  玄人 幸道         refresh_token の範囲を、今の登録の範囲で絞る NarrowScopeOfRefreshToken を足した（#627）
//*  2026/12/30  玄人 幸道         更新の要求の scope を確かめる CheckRequestedScopeOfRefreshToken と、狭める RestrictScopeToRequested を足した（#632）
//*  2027/01/02  玄人 幸道         RecordUserAccessFailed が、この失敗で断り始めたかを返すようにした（認証の失敗の行の理由。#654）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
#if NETFX
using MultiPurposeAuthSite.Entity;
#endif
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Util.Sts;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Password;

using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;
using Touryo.Infrastructure.Public.FastReflection;
using Touryo.Infrastructure.Public.Security.Jwt;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>CmnEndpoints（トークンの発行の共通部品（ロックアウト・CheckClientMode・DPoP・応答））</summary>
    public partial class CmnEndpoints
    {
        #region Common

        #region Private

        #region 利用者のロックアウト

        /// <summary>この配備で、利用者のロックアウトを使うか</summary>
        /// <param name="user">ApplicationUser</param>
        /// <returns>使うなら true</returns>
        /// <remarks>
        /// **画面のサインインと同じ条件で判定する**（#305 の段階 4）。
        /// **`UserLockoutEnabledByDefault` が false の配備では、何もしない**
        /// （`SignInManager.PasswordSignInAsync` に渡している値と同じ）。
        /// </remarks>
        private static bool UserLockoutEnabled(ApplicationUser user)
        {
            return Config.UserLockoutEnabledByDefault
                && 0 < Config.MaxFailedAccessAttemptsBeforeLockout
                && CmnUserStore.GetLockoutEnabled(user);
        }

        /// <summary>いま、この利用者を断っているか</summary>
        /// <param name="user">ApplicationUser</param>
        /// <returns>断っていれば true</returns>
        private static bool IsUserLockedOut(ApplicationUser user)
        {
            if (!CmnEndpoints.UserLockoutEnabled(user))
            {
                return false;
            }

            DateTimeOffset? lockoutEnd = CmnUserStore.GetLockoutEndDate(user);

            return lockoutEnd.HasValue && DateTimeOffset.UtcNow < lockoutEnd.Value;
        }

        /// <summary>パスワードの失敗を 1 回数える（上限に達したら断り始める）</summary>
        /// <param name="user">ApplicationUser</param>
        /// <returns>**この失敗で断り始めたか**（認証の失敗の行の理由を決める。#654）</returns>
        /// <remarks>
        /// **`UserManager.AccessFailedAsync` と同じ段取り**にしてある
        /// （**上限に達したら期限を入れ、回数は 0 に戻す**）。
        /// **`CmnUserStore` の設定子は、物に書かない**ので、**`Update` で書く。**
        /// </remarks>
        private static bool RecordUserAccessFailed(ApplicationUser user)
        {
            if (!CmnEndpoints.UserLockoutEnabled(user))
            {
                return false;
            }

            bool started = false;

            CmnEndpoints.RetryOnUserConflict(user, (current) =>
            {
                int count = CmnUserStore.IncrementAccessFailedCount(current);
                bool lockedOut = Config.MaxFailedAccessAttemptsBeforeLockout <= count;

                if (lockedOut)
                {
                    CmnUserStore.SetLockoutEndDate(current,
                        DateTimeOffset.UtcNow.Add(Config.DefaultAccountLockoutTimeSpanFromSeconds));

                    CmnUserStore.ResetAccessFailedCount(current);
                }

                CmnUserStore.Update(current);

                //  **断り始めた 1 回だけ、ログに残す**（書けてから。競合したらやり直すため）。
                started = lockedOut; // やり直したら、最後に書けた回の値

                if (lockedOut)
                {
                    Logging.MyOperationTrace(string.Format(
                        "{0}({1}) was locked out. (too many password failures at the token endpoint)",
                        current.Id, current.UserName));
                }
            });

            return started;
        }

        /// <summary>利用者の更新を、競合したら読み直してやり直す（#316）</summary>
        /// <param name="user">ApplicationUser</param>
        /// <param name="operation">読み直した物を受け取り、更新する操作</param>
        /// <remarks>
        /// **やり直しても書けなければ、ログに残して諦める。**
        /// **この口の応答は、数えられたかどうかに関わらないので、500 にしない。**
        /// </remarks>
        private static void RetryOnUserConflict(ApplicationUser user, Action<ApplicationUser> operation)
        {
            ApplicationUser current = user;

            for (int i = 0; i < CmnUserStore.ConcurrencyRetryCount; i++)
            {
                try
                {
                    operation(current);
                    return;
                }
                catch (CmnUserStore.ConcurrencyException)
                {
                    System.Threading.Thread.Sleep(CmnUserStore.ConcurrencyRetryDelayMilliseconds());

                    current = CmnUserStore.FindById(user.Id);

                    if (current == null)
                    {
                        return;
                    }
                }
            }

            Logging.MyOperationTrace(string.Format(
                "{0}({1}) could not be updated. (conflicts at the token endpoint)", user.Id, user.UserName));
        }

        /// <summary>古い形のパスワードのハッシュを、今の形に置き換える（#575）</summary>
        /// <param name="user">ApplicationUser（照合に通った利用者）</param>
        /// <param name="password">照合に通ったパスワード</param>
        /// <remarks>
        /// **パスワードは変わっていない**ので、ハッシュだけを置き換える（`ReplacePasswordHash`。変更日も SecurityStamp も変えない）。
        /// **画面のサインイン（`UserManagerCore`・`ApplicationUserManager` の `VerifyPasswordAsync`）と同じ扱い。**
        /// **書けなくても応答は変えない**（次の照合で置き換える）。
        /// **競合して読み直したら、ハッシュが照合したハッシュのままのときだけ置き換える**（その間にパスワードを変えていたら、古いパスワードで書き戻さない。#575 の別モデルのレビュー）。
        /// </remarks>
        private static void ReplaceUserPasswordHash(ApplicationUser user, string password)
        {
#if NETFX
            string hash = (new CustomPasswordHasher()).HashPassword(password);
#else
            string hash = (new CustomPasswordHasher<ApplicationUser>()).HashPassword(user, password);
#endif
            string verified = user.PasswordHash;

            CmnEndpoints.RetryOnUserConflict(user, (current) =>
            {
                if (!string.Equals(current.PasswordHash, verified, StringComparison.Ordinal))
                {
                    return;
                }

                current.ReplacePasswordHash(hash);
                CmnUserStore.Update(current);
            });
        }

        /// <summary>成功したので、数えた分を消す</summary>
        /// <param name="user">ApplicationUser</param>
        /// <remarks>**書くことが無ければ、書かない**（成功のたびに UPDATE を撃たない）。</remarks>
        private static void ResetUserAccessFailed(ApplicationUser user)
        {
            if (!CmnEndpoints.UserLockoutEnabled(user))
            {
                return;
            }

            if (CmnUserStore.GetAccessFailedCount(user) == 0
                && !CmnUserStore.GetLockoutEndDate(user).HasValue)
            {
                return;
            }

            CmnEndpoints.RetryOnUserConflict(user, (current) =>
            {
                CmnUserStore.ResetAccessFailedCount(current);
                CmnUserStore.SetLockoutEndDate(current, null);

                CmnUserStore.Update(current);
            });
        }

        #endregion

        #region IsAcceptableEncryptionKey

        /// <summary>id_token の暗号化に使ってよい鍵か（#482）</summary>
        /// <param name="jwkString">登録の JWK（JSON）</param>
        /// <returns>**RSA で 2048 ビットより短ければ false**。読めない JSON は true（以前どおりの扱いに任せる）</returns>
        /// <remarks>
        /// **RFC 7518 §4.2・§4.3 は、RSA-OAEP に 2048 ビット以上の鍵を求める**（MUST）。
        /// **判定は Open棟梁 の `JwsFactory.HasAcceptableKeyLength`**（署名の検証の鍵と同じ。#477・#491）。
        /// **外から来る値で例外にしない**（#294）。
        /// </remarks>
        internal static bool IsAcceptableEncryptionKey(string jwkString)
        {
            JObject jwk;

            try
            {
                jwk = JToken.Parse(jwkString) as JObject;
            }
            catch (JsonException)
            {
                return true;
            }

            return jwk == null || JwsFactory.HasAcceptableKeyLength(jwk);
        }

        #endregion

        #region CheckClientMode

        /// <summary>CheckClientMode</summary>
        /// <param name="client_id">ClientId</param>
        /// <param name="flow">経路</param>
        /// <param name="proof">その要求で、クライアントが何を証明したか</param>
        /// <param name="clientMode">クライアントに登録されたClientMode</param>
        /// <param name="jwkString">jwkString</param>
        /// <param name="err">Dictionary(string, string)</param>
        /// <returns>継続の可否</returns>
        /// <remarks>
        /// **「経路 × 証明 → 通す登録種別」を ClientModePolicy の表で引く（#224 の段階 1）。**
        /// 以前は水準（permittedLevel）との大小で判定していた。表は、その判定をそのまま展開したもので、
        /// **判定の結果は 1 つも変えていない**（全組み合わせを突き合わせて確認した）。
        ///
        /// **トークンに載せるクレームは clientMode を使う**（#220）。
        ///
        /// 段階 2 で、拒否のエラー コードを unauthorized_client に改め（以前は unsupported_grant_type）、
        /// **既知でない登録値は fapi2 とみなさず、不正として拒否する**ようにした。
        /// </remarks>
        private static bool CheckClientMode(
            string client_id,
            ClientModePolicy.Flow flow,
            ClientModePolicy.Proof proof,
            out OAuth2AndOIDCEnum.ClientMode clientMode,
            out string jwkString,
            out Dictionary<string, string> err)
        {
            // out
            jwkString = "";
            err = new Dictionary<string, string>();
            clientMode = OAuth2AndOIDCEnum.ClientMode.normal;

            if (string.IsNullOrEmpty(client_id))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_client);
                err.Add(OAuth2AndOIDCConst.error_description, string.Format("client_id is not set."));
                return false; // NullOrEmptyだとmode無しとかになるのでここで切る。
            }

            // **登録された署名 alg が、扱える値かを確かめる**（#129 の段階 2）。
            //   **既知でない値は、不正な登録として拒否する**（#224 と同じ方針）。
            //   ここで止めないと、**発行の直前で既定（RS256）に落ちて、設定の誤りが分からない。**
            string signingAlg = Helper.GetInstance().GetIdTokenSignedResponseAlg(client_id);

            //   **鍵を設定していない alg も断る**（RSA の鍵は alg ごと。#571）。
            if (!SigningKeys.IsAvailable(signingAlg))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);
                err.Add(OAuth2AndOIDCConst.error_description,
                    "The registered id_token_signed_response_alg is not supported.");
                return false;
            }

            // **JARM の署名 alg も同じく確かめる**（#370）。**応答を返す直前に例外にしないため。**
            if (!SigningKeys.IsAvailable(Helper.GetInstance().GetAuthorizationSignedResponseAlg(client_id)))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);
                err.Add(OAuth2AndOIDCConst.error_description,
                    "The registered authorization_signed_response_alg is not supported.");
                return false;
            }

            // **登録で許されたグラントか**（RFC 7591 §2 の `grant_types`。#307 の段階 1）。
            //   **`ClientModePolicy` の手前で絞る。**
            //   **登録が無ければ絞らない**（既存の登録を壊さないため）。
            //   RFC 6749 §5.2 : 認証済みのクライアントに許されていないグラントは unauthorized_client。
            if (!CmnEndpoints.CheckClientGrantType(client_id, flow))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);
                err.Add(OAuth2AndOIDCConst.error_description,
                    "This grant_type is not registered for this client.");
                return false;
            }

            // 登録された種別
            string clientModeString = Helper.GetInstance().GetClientMode(client_id);

            // RFC 6749 5.2 : 認証済みのクライアントに許されていないグラントは unauthorized_client。
            //   以前は unsupported_grant_type（サーバがそのグラントを扱わない、の意）を返していた（#224 の段階 2）。
            if (!ClientModePolicy.TryParse(clientModeString, out clientMode))
            {
                // **既知のどれにも当たらない登録値（空・書き間違い）は、不正な登録として拒否する。**
                //   以前は fapi2 とみなしていた（#224 の段階 2）。
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);

                if (string.IsNullOrEmpty(clientModeString))
                {
                    err.Add(OAuth2AndOIDCConst.error_description, "This client is not set the mode.");
                }
                else
                {
                    err.Add(OAuth2AndOIDCConst.error_description, string.Format(
                        "The mode of this client ({0}) is invalid.", clientModeString));
                }

                return false;
            }

            if (clientModeString == OAuth2AndOIDCEnum.ClientMode.fapi2.ToStringByEmit())
            {
                // fapi2 の登録は、JWK（RSA 公開鍵）も読む
                //   **登録が無い・壊れていれば空**（#294。以前は列が NULL だと 500 だった）。
                //   **空なら JWE にせず JWS で返す**（`CreateAccessTokenResponse`）。
                jwkString = JwtUtil.DecodeRegisteredJwk(
                    Helper.GetInstance().GetJwkRsaPublickey(client_id));
            }

            if (ClientModePolicy.IsAllowed(clientMode, flow, proof))
            {
                //  **id_token を暗号化する RSA の鍵が 2048 ビットより短ければ、その登録の要求を断る**（#482）。
                //    **RFC 7518 §4.2・§4.3 は、RSA-OAEP に 2048 ビット以上の鍵を求める**（MUST）。
                //    **判定は、署名の検証の鍵（#477）と同じ Open棟梁 の部品**（`JwsFactory.HasAcceptableKeyLength`）。
                //    **暗号化せずに返すことはしない**（暗号化を求める登録に、平文の id_token を返さない。#482 の決め）。
                //    **`openid` を含まない要求も断る**（登録の誤りなので、早く気付かせる。#482 の決め）。
                //    **鍵が無い・壊れているときは、以前どおり**（空なら JWS で返す。#294）。
                if (!string.IsNullOrEmpty(jwkString) && !CmnEndpoints.IsAcceptableEncryptionKey(jwkString))
                {
                    jwkString = "";
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);
                    err.Add(OAuth2AndOIDCConst.error_description,
                        "The RSA key registered for encrypting the ID token is shorter than 2048 bits.");
                    return false;
                }

                return true;
            }

            // エラーを追加（説明文は水準の言い回しをやめた。#224）
            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.unauthorized_client);
            err.Add(OAuth2AndOIDCConst.error_description, string.Format(
                "This client ({0}) is not allowed to use this flow.", clientModeString));

            return false;
        }

        #endregion

        #region DPoP（#311 の段階 1）

        /// <summary>DPoP の証明が在れば検証する（#311 の段階 1）</summary>
        /// <param name="dPoPProof">`DPoP` ヘッダの値（無ければ空）</param>
        /// <param name="jkt">out : 鍵の指紋（証明が無ければ空）</param>
        /// <param name="err">エラーを入れる辞書</param>
        /// <returns>続けてよければ true</returns>
        /// <remarks>
        /// **証明が無ければ、何もしないで true を返す** —
        /// **DPoP を使わないクライアントは、従来どおり bearer** である
        /// （**既定の挙動を変えない**）。
        ///
        /// **証明が在って通らなければ、`invalid_dpop_proof` で断る**（RFC 9449 §5）。
        /// **黙って bearer に落とさない** — **落とすと、縛ったつもりのクライアントが縛られない。**
        ///
        /// **nonce を要求する配備では、`nonce` も見る**（§8。#311 の段階 4）。
        /// **通らなければ `use_dpop_nonce`** であり、**`invalid_dpop_proof` とは区別する** —
        /// **クライアントは「貰い直して出し直す」ことになる。**
        ///
        /// **`htu` は設定から作る**（`CmnDPoP.TokenEndpointUri`。**要求の `Host` を信じない**）。
        /// </remarks>
        private static bool CheckDPoP(
            string dPoPProof, out string jkt, Dictionary<string, string> err)
        {
            jkt = "";

            if (string.IsNullOrEmpty(dPoPProof))
            {
                return true;
            }

            if (CmnDPoP.Verify(dPoPProof, "POST", CmnDPoP.TokenEndpointUri, CmnDPoP.PurposeAs,
                out jkt, out string error, out string errDescription))
            {
                return true;
            }

            //  **nonce が要るときは `use_dpop_nonce` で断る**（RFC 9449 §8。#311 の段階 4）。
            //    **応答の `DPoP-Nonce` ヘッダで新しい値を渡す**（各アプリの `OAuth2Error`）。
            err.Add(OAuth2AndOIDCConst.error, error);
            err.Add(OAuth2AndOIDCConst.error_description, errDescription);

            return false;
        }

        #endregion

        #region 送信者の拘束を必須にした登録（#346）

        /// <summary>送信者の拘束を必須にした登録なら、その証明が在るか（#346）</summary>
        /// <param name="client_id">認証できたクライアント</param>
        /// <param name="presentedX509">提示されたクライアント証明書（認証で null にされる前のもの。無ければ null）</param>
        /// <param name="x509">トークンを縛る証明書（**必須の登録では、提示されたものにする**）</param>
        /// <param name="jkt">DPoP の証明の鍵の指紋（証明が無ければ空）</param>
        /// <param name="err">エラーを入れる辞書</param>
        /// <param name="flow">経路（fapi2 の強制を掛けるかを、`ClientModePolicy` で決めるため。#429）</param>
        /// <param name="proof">その要求で証明したこと（同上）</param>
        /// <returns>続けてよければ true</returns>
        /// <remarks>
        /// | 登録 | 証明が無いとき | 根拠 |
        /// |---|---|---|
        /// | `dpop_bound_access_tokens` | **`invalid_request` で断る** | RFC 9449 §5.2（断る MUST。コードは決めていない） |
        /// | `tls_client_certificate_bound_access_tokens` | **`invalid_request` で断る** | RFC 8705 §3.4（エラーか、縛らないトークンかはサーバが決める。**ここでは断る**） |
        /// | **`client_mode=fapi2`**（項目によらない） | **DPoP の鍵にも証明書にも縛れなければ `invalid_request` で断る**（**その経路と証明が fapi2 に許されているときだけ**。許されない組み合わせは、後の `CheckClientMode` が `unauthorized_client`） | FAPI 2.0 Security Profile §5.3.2.1 の 4・5（#429） |
        ///
        /// **`invalid_dpop_proof` にしない** — それは「証明が在って、通らなかった」ときのコード（RFC 9449 §5）。
        /// **`invalid_client` にしない** — クライアントの認証は通っている。
        ///
        /// **証明書は、提示されたものでトークンを縛る。** クライアント認証は、**秘密・`client_assertion` で認証したとき
        /// x509 を null にする**（証明書で縛るのは `tls_client_auth` のときだけ）。**必須にした登録では、
        /// 認証の方法によらず縛る**（RFC 8705 §3 は、縛ることを認証の方法と切り離している）。
        ///
        /// **トークンを縛る証明書（x509）**は、登録と DPoP の証明の有無で次のとおり決める。
        ///
        /// | 証明書を必須にした登録か | DPoP の証明 | x509（証明書に縛るか） | 根拠 |
        /// |---|---|---|---|
        /// | 必須 | 有無によらず | **提示された証明書**（認証の方法によらず縛る） | RFC 8705 §3・§3.4 |
        /// | 必須にしていない | 無い | **触らない**（`tls_client_auth` なら認証した証明書に縛る。ほかは null） | RFC 8705 §3（#346） |
        /// | 必須にしていない | 在る | **null**（DPoP の鍵だけに縛る） | RFC 8705 §4・§3.4・RFC 9449 §1（#423） |
        /// </remarks>
        private static bool CheckSenderConstraint(string client_id,
            X509Certificate2 presentedX509, ref X509Certificate2 x509,
            string jkt, Dictionary<string, string> err,
            ClientModePolicy.Flow flow, ClientModePolicy.Proof proof)
        {
            if (string.IsNullOrEmpty(jkt)
                && Helper.GetInstance().GetClientDPoPBoundAccessTokens(client_id))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                err.Add(OAuth2AndOIDCConst.error_description, "A DPoP proof is required for this client.");
                return false;
            }

            if (Helper.GetInstance().GetClientTlsCertBoundAccessTokens(client_id))
            {
                if (presentedX509 == null)
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                    err.Add(OAuth2AndOIDCConst.error_description, "A client certificate is required for this client.");
                    return false;
                }

                x509 = presentedX509;
            }
            else if (!string.IsNullOrEmpty(jkt))
            {
                //  **DPoP で縛るなら、証明書には縛らない**（#423）。
                //    **`tls_client_auth` で認証すると x509 が残り、DPoP の鍵と証明書の両方に縛っていた**ので、
                //    **DPoP だけで資源を呼ぶ RP が 401 になった**（資源は `x5t#S256` があれば証明書を求める）。
                //    **mTLS の認証と、証明書に縛ることは別々に選べる**（RFC 8705 §4。§3.4 の既定は縛らない）。
                //    **DPoP は、認証の方法によらず縛れる**（RFC 9449 §1）。**縛りは DPoP の鍵で足りる**ので、
                //    **送信者に縛らないトークンが出ることは無い**（FAPI 2.0 Security Profile §5.3.2.1 の 4）。
                x509 = null;
            }

            //  **fapi2 の登録は、登録の項目によらず、送信者に縛ったトークンだけを出す**（FAPI 2.0 Security Profile §5.3.2.1 の 4・5。#429）。
            //    **DPoP の鍵（jkt）にも、証明書（`tls_client_auth` で認証したもの・必須にした登録で提示したもの）にも縛れなければ断る。**
            //    **以前は、登録の項目（上の 2 つ）を立てた登録だけを強制していた**（#346。D-16）ので、
            //    **`private_key_jwt` の fapi2 の登録が DPoP を添えずに要求すると、縛りの無い Bearer のトークンが出た**（#424 の別モデルのレビューの指摘）。
            //    **その経路と証明が fapi2 に許されているときだけ見る**（許されない組み合わせ、たとえば client_secret の fapi2 は、
            //    従来どおり後の `CheckClientMode` が `unauthorized_client` で断る。`RT-424.3`）。**normal などの登録は変えない。**
            //  **fapi1・fapi_ciba も同じ**（FAPI 1.0 Advanced §5.2.2 の 5。FAPI-CIBA §5.2.2 が取り込む。#499・#502）。
            //    **#429 は FAPI 2.0 の規定として fapi2 だけに入れ、FAPI 1.0 の側に横展開していなかった**（#496 の棚卸しで見つけた）。
            //    **縛り方は、fapi2 と同じく DPoP の鍵か証明書**（FAPI 1.0 は MTLS を扱うことを求め、DPoP には触れない。MTLS も扱っている）。
            if (string.IsNullOrEmpty(jkt) && x509 == null
                && CmnEndpoints.RequiresSenderConstraint(client_id, flow, proof))
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_request);
                err.Add(OAuth2AndOIDCConst.error_description,
                    "A sender-constrained access token (DPoP or a client certificate) is required for this client.");
                return false;
            }

            return true;
        }

        /// <summary>登録の項目によらず、送信者に縛ったトークンだけを出す登録・経路か</summary>
        /// <param name="client_id">client_id</param>
        /// <param name="flow">経路</param>
        /// <param name="proof">何を証明したか</param>
        /// <returns>縛りを強制するなら true</returns>
        /// <remarks>
        /// **FAPI の登録種別（fapi1・fapi2・fapi_ciba）**で、**その経路と証明がその種別に許されているときだけ** true。
        /// **許されない組み合わせは、後の `CheckClientMode` が `unauthorized_client` で断る**ので、ここでは見ない（`RT-424.3`）。
        /// | 種別 | 根拠 |
        /// |---|---|
        /// | fapi2 | FAPI 2.0 Security Profile §5.3.2.1 の 4（#429） |
        /// | fapi1 | FAPI 1.0 Advanced §5.2.2 の 5（#499） |
        /// | fapi_ciba | FAPI-CIBA §5.2.2（FAPI 1.0 Advanced §5.2.2 を取り込む）（#502） |
        /// </remarks>
        private static bool RequiresSenderConstraint(string client_id,
            ClientModePolicy.Flow flow, ClientModePolicy.Proof proof)
        {
            if (!ClientModePolicy.TryParse(
                Helper.GetInstance().GetClientMode(client_id), out OAuth2AndOIDCEnum.ClientMode clientMode))
            {
                return false;
            }

            switch (clientMode)
            {
                case OAuth2AndOIDCEnum.ClientMode.fapi1:
                case OAuth2AndOIDCEnum.ClientMode.fapi2:
                case OAuth2AndOIDCEnum.ClientMode.fapi_ciba:
                    return ClientModePolicy.IsAllowed(clientMode, flow, proof);
                default:
                    return false;
            }
        }

        #endregion

        #region DPoP の鍵への紐づけ（#311 の段階 4）

        /// <summary>この code が鍵に縛られていないか、同じ鍵の証明が在るか（RFC 9449 §10）</summary>
        /// <param name="code">認可コード</param>
        /// <param name="jkt">この要求の証明の鍵の指紋（証明が無ければ空）</param>
        /// <param name="err">エラーを入れる辞書</param>
        /// <returns>続けてよければ true</returns>
        /// <remarks>
        /// **認可要求で `dpop_jkt` を送っていたら、その鍵でしか引き換えられない。**
        /// **送っていなければ、何も変わらない**（**既定の挙動を変えない**）。
        /// </remarks>
        private static bool CheckDPoPJktOfCode(
            string code, string jkt, Dictionary<string, string> err)
        {
            return CmnEndpoints.CheckDPoPJkt(
                AuthorizationCodeProvider.GetDPoPJkt(code), jkt, "code", err);
        }

        /// <summary>この refresh_token が鍵に縛られていないか、同じ鍵の証明が在るか（RFC 9449 §5）</summary>
        /// <param name="refresh_token">refresh_token</param>
        /// <param name="jkt">この要求の証明の鍵の指紋（証明が無ければ空）</param>
        /// <param name="err">エラーを入れる辞書</param>
        /// <returns>続けてよければ true</returns>
        /// <remarks>
        /// **預けた payload の `cnf.jkt` を見る**（`CmnAccessToken.JktOfPayload`）。
        /// **消費しないで読む**（`RefreshTokenProvider.Refer`） —
        /// **ローテーションを起こさずに断る**ためである。
        ///
        /// **使用済み・存在しない refresh_token では空が返る** →
        /// **ここは通り、後の `Receive` が `invalid_grant` で断る**（**従来の断り方を変えない**）。
        /// </remarks>
        private static bool CheckDPoPJktOfRefreshToken(
            string refresh_token, string jkt, Dictionary<string, string> err)
        {
            return CmnEndpoints.CheckDPoPJkt(
                CmnAccessToken.JktOfPayload(RefreshTokenProvider.Refer(refresh_token)),
                jkt, "refresh_token", err);
        }

        /// <summary>預ける refresh_token の payload に、利用者の SecurityStamp を書く（#294）</summary>
        /// <param name="client_id">client_id</param>
        /// <param name="sub">payload の sub</param>
        /// <param name="payload">預ける payload</param>
        /// <returns>書き換えた payload</returns>
        /// <remarks>
        /// **更新のときに `CheckUserOfRefreshToken` が照合する。**
        /// **利用者を引けなければ書かない**（書いていなければ、照合は利用者が居るかだけになる）。
        /// **STS 専用モードでも書く**（影の行が SecurityStamp を持つ。#595。以前は、引くたびに作り直す試験用の利用者で定まらず、書かなかった）。
        /// </remarks>
        private static string BindUserOfRefreshToken(string client_id, string sub, string payload)
        {
            ApplicationUser user = PPIDExtension.GetUserFromSub(client_id, sub);

            return CmnAccessToken.BindSecurityStamp(payload, user?.SecurityStamp);
        }

        /// <summary>預かった refresh_token の利用者が居て、SecurityStamp が変わっていないか（#294）</summary>
        /// <param name="client_id">client_id</param>
        /// <param name="payload">預かった payload（**SecurityStamp のハッシュを外して返す**）</param>
        /// <returns>使ってよければ true</returns>
        /// <remarks>
        /// **以前は、利用者を消しても、パスワードを変えても、refresh_token で access_token を取り続けられた**
        /// （`RefreshTokenDictionary` には利用者の列が無く、更新は預けた payload から作り直すだけだった）。
        ///
        /// | 断る場合 | |
        /// |---|---|
        /// | **利用者が居ない** | **消された**（sub の対応表は、利用者と一緒に消える） |
        /// | **SecurityStamp が変わった** | **パスワードの変更・リセット**など（Identity が更新する操作） |
        ///
        /// **ハッシュが書かれていない refresh_token**（この確認を入れる前に発行したもの）は、
        /// **利用者が居るかだけを見る**（次の更新で、ハッシュの書かれたものに入れ替わる）。
        /// **STS 専用モードでも見る**（`BindUserOfRefreshToken` と同じ。**外のストアに居なくなった利用者は、居ない利用者として断る**。#595）。
        /// </remarks>
        private static bool CheckUserOfRefreshToken(string client_id, ref string payload)
        {
            payload = CmnAccessToken.TakeSecurityStamp(payload, out string securityStampHash);

            if (string.IsNullOrEmpty(payload))
            {
                return true;
            }

            string sub = "";

            try
            {
                JObject jobj = (JObject)JsonConvert.DeserializeObject(payload);
                sub = (jobj == null) ? "" : ((string)jobj[OAuth2AndOIDCConst.sub] ?? "");
            }
            catch (Exception)
            {
                sub = "";
            }

            ApplicationUser user = string.IsNullOrEmpty(sub)
                ? null : PPIDExtension.GetUserFromSub(client_id, sub);

            if (user == null)
            {
                return false;
            }

            return string.IsNullOrEmpty(securityStampHash)
                || string.Equals(securityStampHash,
                    CmnAccessToken.HashSecurityStamp(user.SecurityStamp), StringComparison.Ordinal);
        }

        /// <summary>預けた refresh_token の payload の範囲（`scope`）を、今の登録の範囲で絞る（#627）</summary>
        /// <param name="client_id">client_id</param>
        /// <param name="payload">預けた payload（`CheckUserOfRefreshToken` を通した後）</param>
        /// <param name="narrowed">絞った payload（変わらなければ、渡した payload のまま）</param>
        /// <returns>続けてよければ true。**預けた範囲が空でなく、絞った結果が空なら false**（更新は `invalid_grant`、照会は `active=false`。RFC 6749 §5.2）</returns>
        /// <remarks>
        /// **以前は、預けた payload の範囲のままアクセス トークンを作っていた**ので、**登録の範囲を狭めても、
        /// それより前に出した refresh_token からは、外した範囲のアクセス トークンを作り続けられた**
        /// （ほかのグラントは、発行のときに `Helper.FilterSupportedScopes(scopes, client_id)` で絞っている）。
        /// **絞るのは、作るアクセス トークン（と照会の応答）だけ**。**入れ替えて出す新しい refresh_token には、元の範囲を預ける**
        /// （RFC 6749 §6 : 新しい refresh_token の範囲は、要求の refresh_token の範囲と同じでなければならない）。
        /// **読み方は、日付の形の文字列を日付に変えない**（`JwtUtil.TryParseObjectAsIs`。#403）。**読めなければ、渡した payload のまま**（後の作成が断る）。
        /// </remarks>
        internal static bool NarrowScopeOfRefreshToken(string client_id, string payload, out string narrowed)
        {
            narrowed = payload;

            if (string.IsNullOrEmpty(payload))
            {
                return true;
            }

            JObject jobj = JwtUtil.TryParseObjectAsIs(payload);

            if (jobj == null)
            {
                return true;
            }

            List<string> stored = CmnAccessToken.ScopesOf(jobj);

            if (stored.Count == 0)
            {
                return true;
            }

            List<string> kept = new List<string>(Helper.FilterSupportedScopes(stored, client_id));

            if (kept.Count == 0)
            {
                return false;
            }

            string scope = string.Join(" ", kept);

            if (scope != string.Join(" ", stored))
            {
                jobj[OAuth2AndOIDCConst.scope] = scope;
                narrowed = jobj.ToString(Formatting.None);
            }

            return true;
        }

        /// <summary>更新の要求の scope が、refresh_token の元の範囲の中にあり、今の登録で絞っても残るか（#632）</summary>
        /// <param name="client_id">client_id</param>
        /// <param name="payload">預けた payload（消費せずに読んだもの）</param>
        /// <param name="requested">要求の scope（空でない）</param>
        /// <param name="err">エラーを入れる辞書</param>
        /// <returns>続けてよければ true。**元の範囲の外を含む、または今の登録で絞ると空なら false（`invalid_scope`）**</returns>
        /// <remarks>
        /// **RFC 6749 §6 : 求める範囲は、元の範囲に無いものを含んではならない**（MUST NOT）。**含めば `invalid_scope`**（§5.2 : 「exceeds the scope granted by the resource owner」）。
        /// **比べ方は大文字小文字を区別する**（§3.3 : scope の値は大文字小文字を区別する）。
        /// **元の範囲の中でも、今の登録に無いものは、ほかのグラントと同じく黙って外す**（§3.3 の MAY。#627 の絞り込みと同じ `Helper.FilterSupportedScopes`）。
        /// **外すと何も残らないなら `invalid_scope`**（要求を直せば通りうる）。**読めない payload は通す**（後の作成が断る。`NarrowScopeOfRefreshToken` と同じ）。
        /// </remarks>
        internal static bool CheckRequestedScopeOfRefreshToken(
            string client_id, string payload, List<string> requested, Dictionary<string, string> err)
        {
            JObject jobj = JwtUtil.TryParseObjectAsIs(payload);

            if (jobj == null)
            {
                return true;
            }

            List<string> stored = CmnAccessToken.ScopesOf(jobj);

            foreach (string s in requested)
            {
                if (!stored.Contains(s))
                {
                    err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_scope);
                    err.Add(OAuth2AndOIDCConst.error_description, "The requested scope exceeds the scope of the refresh_token.");
                    return false;
                }
            }

            if (new List<string>(Helper.FilterSupportedScopes(requested, client_id)).Count == 0)
            {
                err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_scope);
                err.Add(OAuth2AndOIDCConst.error_description, "None of the requested scopes is allowed for the client now.");
                return false;
            }

            return true;
        }

        /// <summary>作るアクセス トークンの payload の範囲を、要求の scope に狭める（#632）</summary>
        /// <param name="payload">作るアクセス トークンの payload（#627 で絞った後）</param>
        /// <param name="requested">要求の scope（空でない。`CheckRequestedScopeOfRefreshToken` を通したもの）</param>
        /// <param name="restricted">狭めた payload（変わらなければ、渡した payload のまま）</param>
        /// <returns>続けてよければ true。**狭めた結果が空なら false**</returns>
        /// <remarks>
        /// **並びは、元の範囲の並びのまま**（要求の並びにしない）。**読めない payload は、渡したまま**（後の作成が断る）。
        /// </remarks>
        internal static bool RestrictScopeToRequested(string payload, List<string> requested, out string restricted)
        {
            restricted = payload;

            JObject jobj = JwtUtil.TryParseObjectAsIs(payload);

            if (jobj == null)
            {
                return true;
            }

            List<string> current = CmnAccessToken.ScopesOf(jobj);
            List<string> kept = current.FindAll(s => requested.Contains(s));

            if (kept.Count == 0)
            {
                return false;
            }

            if (kept.Count != current.Count)
            {
                jobj[OAuth2AndOIDCConst.scope] = string.Join(" ", kept);
                restricted = jobj.ToString(Formatting.None);
            }

            return true;
        }

        /// <summary>縛られているなら、同じ鍵の証明が在るか（#311 の段階 4）</summary>
        /// <param name="boundJkt">縛られている鍵の指紋（縛られていなければ空）</param>
        /// <param name="jkt">この要求の証明の鍵の指紋（証明が無ければ空）</param>
        /// <param name="what">何が縛られているか（`code` / `refresh_token`）</param>
        /// <param name="err">エラーを入れる辞書</param>
        /// <returns>続けてよければ true</returns>
        /// <remarks>
        /// **`invalid_grant` で断る**（`invalid_dpop_proof` ではない）。
        /// **証明そのものは正しく、「この資格情報のものではない」**のであり、
        /// **断られているのは grant の側**である。
        /// **証明の作りが悪いのか、持ち主が違うのかを、クライアントが区別できる。**
        ///
        /// **理由はログに残すが、指紋は出さない**（**そのクライアントを辿れる値**である）。
        /// </remarks>
        private static bool CheckDPoPJkt(
            string boundJkt, string jkt, string what, Dictionary<string, string> err)
        {
            if (string.IsNullOrEmpty(boundJkt))
            {
                // **縛られていない** ＝ 従来どおり。
                return true;
            }

            if (string.Equals(boundJkt, jkt, StringComparison.Ordinal))
            {
                return true;
            }

            err.Add(OAuth2AndOIDCConst.error, OAuth2AndOIDCConst.invalid_grant);
            err.Add(OAuth2AndOIDCConst.error_description,
                string.IsNullOrEmpty(jkt)
                    ? ("A DPoP proof is required for this " + what + ".")
                    : ("The " + what + " is bound to another DPoP key."));

            Logging.MyOperationTrace(string.Format(
                "The {0} is bound to a DPoP key. ({1})", what,
                string.IsNullOrEmpty(jkt) ? "no proof" : "another key"));

            return false;
        }

        #endregion

        #region CreateAccessTokenResponse

        /// <summary>CreateAccessTokenResponse</summary>
        /// <param name="client_id">client_id（**暗号化した id_token の中の JWS の alg を、登録から引く**。#355）</param>
        /// <param name="access_token">string</param>
        /// <param name="refresh_token">string</param>
        /// <param name="jwkString">string</param>
        /// <param name="jkt">DPoP の鍵の指紋（#311 の段階 1。無ければ空）</param>
        /// <param name="expiresIn">access_token に付けた有効期間（null なら `OAuth2AccessTokenExpireTimeSpanFromMinutes`）</param>
        /// <returns>Dictionary(string, object)</returns>
        /// <remarks>
        /// **`expires_in` は、JSON の数値で返す**（RFC 6749 §5.1「Numerical values are included as JSON numbers」。#353）。
        /// **以前は文字列だった**（応答の型が Dictionary(string, string) だったため）。
        ///
        /// **`expires_in` は、実際に付けた期間で返す**（#294）。
        /// **`client_registration` 専用のトークンは期間が短い**（`DcrAccessTokenExpireTimeSpanFromSeconds`）が、
        /// 以前は常に通常の期間を返していた。**クライアントが、切れたトークンを使い続ける**ことになる。
        ///
        /// **`token_type` は、縛ったかどうかで変わる**（RFC 9449 §5）。
        ///
        /// | | `token_type` |
        /// |---|---|
        /// | **DPoP の証明が通った** | **`DPoP`** |
        /// | それ以外 | `bearer`（従来どおり） |
        ///
        /// **クライアントは `token_type` を見て、使うときの出し方を決める**
        /// （`Authorization: DPoP …` ＋ 証明。**段階 2 で照合する**）。
        /// </remarks>
        private static Dictionary<string, object> CreateAccessTokenResponse(
            string client_id, string access_token, string refresh_token, string jwkString, string jkt = null,
            TimeSpan? expiresIn = null)
        {
            Dictionary<string, object> ret = new Dictionary<string, object>();

            // token_type
            ret.Add(OAuth2AndOIDCConst.token_type,
                string.IsNullOrEmpty(jkt)
                    ? OAuth2AndOIDCConst.Bearer.ToLower() : OAuth2AndOIDCConst.DPoP);

            // access_token
            ret.Add(OAuth2AndOIDCConst.AccessToken, access_token);

            // refresh_token
            if (!string.IsNullOrEmpty(refresh_token))
            {
                ret.Add(OAuth2AndOIDCConst.RefreshToken, refresh_token);
            }

            // ヘッダ
            JObject jObjHeader = (JObject)JsonConvert.DeserializeObject(
                            CustomEncode.ByteToString(CustomEncode.FromBase64UrlString(
                                access_token.Split('.')[0]), CustomEncode.us_ascii));
            // ペイロード
            JObject jObjPayload = (JObject)JsonConvert.DeserializeObject(
                            CustomEncode.ByteToString(CustomEncode.FromBase64UrlString(
                                access_token.Split('.')[1]), CustomEncode.us_ascii));

            // id_token
            //  **範囲は `scope` から読む**（独自の `scopes` は読まない。#589）。
            List<string> jAry = CmnAccessToken.ScopesOf(jObjPayload);

            foreach (string s in jAry)
            {
                if (s == OAuth2AndOIDCConst.Scope_Openid)
                {
                    string id_token = "";
                    if (string.IsNullOrEmpty(jwkString))
                    {
                        // JWS
                        //   **access_token のヘッダ alg に揃える**（#129 の段階 2）。
                        //   **渡さないと既定（RS256）に落ちて、access_token と食い違う。**
                        //   **鍵は alg から引く**（#129 の段階 3）ので、ここで alg ごとに分けない。
                        id_token = CmnIdToken.ChangeToIdTokenFromAccessToken(
                            access_token, "", "", // c_hash, s_hash は /token で生成不可
                            HashClaimType.None, "", (string)jObjHeader[JwtConst.alg]);
                    }
                    else
                    {
                        // JWE（**鍵と kid は SigningKeys から引く**。#352）
                        //   **中の JWS は、登録の alg が在ればそれ（access_token と同じ）、無ければ ES256**（#355）。
                        //   **以前は alg を渡さず、登録にかかわらず ES256 だった。**
                        id_token = CmnIdToken.ChangeToIdTokenFromAccessToken(
                            access_token, "", "", // c_hash, s_hash は /token で生成不可
                            HashClaimType.None, jwkString, CmnIdToken.SigningAlgForEncrypted(client_id));
                    }

                    if (!string.IsNullOrEmpty(id_token))
                    {
                        ret.Add(OAuth2AndOIDCConst.IDToken, id_token);
                    }
                }
            }

            // expires_in（**JSON の数値**。RFC 6749 §5.1。#353）
            ret.Add(OAuth2AndOIDCConst.expires_in, (int)(expiresIn
                ?? Config.OAuth2AccessTokenExpireTimeSpanFromMinutes).TotalSeconds);

            // scope
            // 発行したスコープを返す。要求と異なる場合は必須（RFC 6749 5.1）。
            // scopes_supported に無いスコープは発行しないので、要求と異なることがある（#198）。
            List<string> issued = new List<string>();
            foreach (string s in jAry)
            {
                if (!string.IsNullOrEmpty(s))
                {
                    issued.Add(s);
                }
            }

            if (issued.Count > 0)
            {
                ret.Add(OAuth2AndOIDCConst.scope, string.Join(" ", issued));
            }

            return ret;
        }

        #endregion

        #endregion

        #endregion
    }
}