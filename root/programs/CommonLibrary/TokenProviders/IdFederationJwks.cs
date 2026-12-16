//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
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
//* クラス名        ：IdFederationJwks
//* クラス日本語名  ：ID 連携（OIDC）の上流の署名鍵を、設定から決めて引く
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/12  玄人 幸道         新規（#289 の段階 2）
//*  2026/10/13  玄人 幸道         上流のJWK SetのURLを直に指せるようにした（#290）
//*  2026/10/13  玄人 幸道         上流n件から読めるようにした（#292 の段階 1）
//*  2026/10/31  玄人 幸道         Extensions/Sts から TokenProviders へ移した（配置の見直し。#294）
//*  2026/11/06  玄人 幸道         コメントの設定キー SpRp_Isser を、改名後の SpRp_Issuer にした（OpenTouryo#666。#339）
//*  2026/12/16  玄人 幸道         上流の鍵を作る KeyFromJwk・KeyFromCertificate を足した。短い鍵（OpenTouryo#816）・読めない証明書を、例外にせず理由を残して null にする（#573・#554）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;

using System;
using System.Threading.Tasks;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Security.Jwt;
using MultiPurposeAuthSite.Extensions.Sts;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>
    /// ID 連携（OIDC）の上流の署名鍵を、**設定から決めて**引く（#289 の段階 2）。
    /// </summary>
    /// <remarks>
    /// **この型は「設定の読み方」だけを持つ。**
    /// **protocol と HTTP とキャッシュは `RemoteJwkSetStore`（Open棟梁）**に在る。
    ///
    /// | | この配備での決め方 |
    /// |---|---|
    /// | **上流の JWK Set** | **設定の `IdFederationJwkSetUri`**（書いてあれば、discovery を読まない。#290） |
    /// | **discovery の在り処** | **設定の `IdFederationOidcDiscoveryUrl`** → **`IdFederationAuthorizeEndpoint` の基底**（`https://host/authorize` → `https://host/.well-known/openid-configuration`） |
    /// | **期待する Issuer** | **上流の登録の `issuer`**（#292 の段階 1。**登録が無ければ `SpRp_Issuer`**） |
    ///
    /// **設定を先に見る**（SAML2 側の `IdFederationSaml2MetadataUrl` と対称）。
    /// **組み立てでは足りない配備がある** — **パスの下に discovery を置く OP**
    /// （`https://host/tenant/v2.0/.well-known/openid-configuration`）には、**基底だけでは当たらない。**
    ///
    /// **`iss` そのものから引かない。** **この製品の `IssuerId` は論理名**であり
    /// （雛形は `https://ssoauth.opentouryo.com`）、**待ち受けている URL とは別**だからである
    /// （実測 : 開発・E2E の上流は `https://localhost:44301`）。
    /// **「`iss` を URL として引く」形は、`IssuerId` を URL にできる配備でしか成り立たない。**
    ///
    /// **引けなければ null を返す。**
    /// **呼び出し側は、設定の `.cer`（#289 の段階 1。`IdFederationOidcCerFilePath`）に倒す。**
    ///
    /// | 順 | 鍵の出どころ | ロールオーバー |
    /// |---|---|---|
    /// | 1 | **ここ**（discovery → `jwks_uri` → `kid`） | **追随する** |
    /// | 2 | 設定の `.cer`（段階 1） | **追随しない**（置き直す） |
    /// | 3 | 渡さない（従来どおり） | － |
    /// </remarks>
    public static class IdFederationJwks
    {
        /// <summary>
        /// `id_token` の `kid` に対応する上流の鍵を返す。
        /// </summary>
        /// <param name="idToken">上流から受け取った `id_token`</param>
        /// <returns>検証鍵（引けなければ null）</returns>
        public static async Task<JWS> GetKeyAsync(string idToken)
        {
            //  **上流を指定しない呼び出しは、既定の上流**（従来どおり。#292 の段階 1）。
            return await IdFederationJwks.GetKeyAsync(
                idToken,
                IdFederationUpstreams.GetOrDefault("", IdFederationUpstream.Oidc));
        }

        /// <summary>
        /// `id_token` の `kid` に対応する、**その上流**の鍵を返す（#292 の段階 1）。
        /// </summary>
        /// <param name="idToken">上流から受け取った `id_token`</param>
        /// <param name="upstream">上流の登録（null なら引けない）</param>
        /// <returns>検証鍵（引けなければ null）</returns>
        public static async Task<JWS> GetKeyAsync(string idToken, IdFederationUpstream upstream)
        {
            if (upstream == null || string.IsNullOrEmpty(upstream.Issuer))
            {
                //  **期待する Issuer が無ければ引かない**（照合できない相手を信じない）。
                return null;
            }

            string kid = JwtReader.TryReadKid(idToken);
            JObject jwk = null;

            if (!string.IsNullOrEmpty(upstream.JwkSetUri))
            {
                // 専用設定から引く
                jwk = await RemoteJwkSetStore.GetJwkAsync(upstream.JwkSetUri, kid);
            }
            else
            {
                // Discovery経由で引く
                jwk = await RemoteJwkSetStore.GetJwkByDiscoveryAsync(
                    IdFederationJwks.DiscoveryUrl(upstream), upstream.Issuer, kid);
            }

            if (jwk == null)
            {
                //  **理由を残す**（#253。**鍵そのものは出さない**）。
                Logging.MyOperationTrace("The key of the upstream id_token was not found.");
                return null;
            }

            return IdFederationJwks.KeyFromJwk(jwk);
        }

        /// <summary>
        /// 上流の JWK Set から引いた鍵を、上流の id_token の検証鍵にする（#573）。
        /// </summary>
        /// <param name="jwk">上流の JWK</param>
        /// <returns>検証鍵（使えなければ null）</returns>
        /// <remarks>
        /// **上流の id_token は RS256 で検証する**（設定の証明書に倒す経路と同じ）。
        /// **鍵の種類が合わない・2048 ビットより短い RSA の鍵なら null**（`JwsFactory.CreateFromJwk` が見る。
        /// 長さは OpenTouryo#816 から。RFC 7518 §3.3。#554 の上流の分）。
        /// **使えない理由を、「引けない」と分けて残す**（#253）。**呼び出し側は、設定の証明書（`cer_file_path`）が在ればそれに倒し、無ければ断る**
        /// （JWK Set の鍵が短くても、設定の証明書が 2048 ビット以上なら、その鍵で確かめる。証明書も短ければ `KeyFromCertificate` が null を返して断る）。
        /// </remarks>
        public static JWS KeyFromJwk(JObject jwk)
        {
            JWS jws = (jwk == null) ? null : JwsFactory.CreateFromJwk(JwtConst.RS256, jwk);

            if (jws == null && jwk != null)
            {
                Logging.MyOperationTrace(
                    "The key of the upstream id_token is not usable (not an RSA key, or shorter than 2048 bits).");
            }

            return jws;
        }

        /// <summary>
        /// 設定の上流の証明書（`cer_file_path`）を、上流の id_token の検証鍵にする（#573）。
        /// </summary>
        /// <param name="cerFilePath">証明書のパス</param>
        /// <returns>検証鍵（使えなければ null）</returns>
        /// <remarks>
        /// **2048 ビットより短い RSA の鍵の証明書は、部品が例外で断る**（OpenTouryo#816。RFC 7518 §3.3。#554 の上流の分）。
        /// **以前はコントローラが直に `new JWS_RS256_X509` を呼び、例外が上がっていた**（短い鍵・読めない証明書）。
        /// **例外を受けて理由を残し、null を返す**（呼び出し側は、鍵が無いときと同じく断る。#358）。
        /// </remarks>
        public static JWS KeyFromCertificate(string cerFilePath)
        {
            if (string.IsNullOrEmpty(cerFilePath))
            {
                return null;
            }

            try
            {
                return new JWS_RS256_X509(cerFilePath, "");
            }
            catch (Exception ex)
            {
                //  **鍵そのものは出さない**（#253 と同じ。例外の種類と文言だけ）。
                Logging.MyOperationTrace(string.Format(
                    "The certificate of the upstream is not usable ({0}: {1}).", ex.GetType().Name, ex.Message));
                return null;
            }
        }

        /// <summary>
        /// 上流の discovery の URL を決める（設定 → 口の基底から組み立て）。
        /// </summary>
        /// <returns>URL（決まらなければ空）</returns>
        public static string DiscoveryUrl()
        {
            return IdFederationJwks.DiscoveryUrl(
                IdFederationUpstreams.GetOrDefault("", IdFederationUpstream.Oidc));
        }

        /// <summary>
        /// **その上流**の discovery の URL を決める（設定 → 口の基底から組み立て）。
        /// </summary>
        /// <param name="upstream">上流の登録</param>
        /// <returns>URL（決まらなければ空）</returns>
        public static string DiscoveryUrl(IdFederationUpstream upstream)
        {
            if (upstream == null)
            {
                return "";
            }

            if (!string.IsNullOrEmpty(upstream.DiscoveryUrl))
            {
                // 専用設定から引く
                return upstream.DiscoveryUrl;
            }
            else
            {
                // 口の基底から組み立てる
                return RemoteJwkSetStore.DiscoveryUrlOf(upstream.AuthorizeEndpoint);
            }
        }
    }
}
