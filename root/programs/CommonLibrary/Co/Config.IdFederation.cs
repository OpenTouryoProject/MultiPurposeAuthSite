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
//* クラス名        ：Config
//* クラス日本語名  ：ASP.NET IdentityのConfigクラス（ライブラリ）の ID 連携
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/23  玄人 幸道         新規（Config.cs から partial に分割。#294）
//*  2026/11/06  玄人 幸道         コメントの設定キーを、#339 の後の名前と役割に合わせた（OpenTouryo#666。#339）
//*  2026/12/16  玄人 幸道         単数キーの上流の IdFederationRequireAuthorizationResponseIss を足した（RFC 9207 §2.4。#549）
//*  2026/12/31  玄人 幸道         単数キーの上流から初めて来た利用者を作るか（IdFederationCreateUsers）を足した（#633）
//*  2026/12/31  玄人 幸道         単数キーの上流で、ID 連携だけでサインインさせるメアドのドメイン（IdFederationEmailDomains）を足した（#639）
//**********************************************************************************

using System.Collections.Generic;

#if NETFX
using Newtonsoft.Json;
#else
using Microsoft.Extensions.Configuration;
#endif

using Touryo.Infrastructure.Public.Util;

/// <summary>MultiPurposeAuthSite.Co</summary>
namespace MultiPurposeAuthSite.Co
{
    /// <summary>Config（ID 連携）</summary>
    public partial class Config
    {
        //  **上流の登録は 3 通り**（`IdFederationUpstreams` が n 件の列にまとめる。#292）。
        //    設定ファイルの `IdFederationUpstreams`（複数キー） → user store の行 の順。同じ鍵なら設定が勝つ。
        //    **設定ファイルに 1 行でも在れば、単数キー（互換）は読まない**（user store の行とは併用できる）。
        //    **導線を出すかの判定は `IdFederationUpstream.IsUsable`**（#292 の段階 1。`CanIdFederationBy*` は削除した）。

        #region 折り返し口

        /// <summary>
        /// IDフェデレーション時のRedirectエンドポイント
        /// </summary>
        public static string IdFederationRedirectEndpoint
        {
            get
            {
                return Config.GetRenamedConfigValue("IdFederationRedirectEndpoint");
            }
        }

        /// <summary>
        /// SAML2のID連携で、応答（アサーション）を受け取る口（自分のACS）
        /// </summary>
        /// <remarks>
        /// **上流のクライアント登録（`redirect_uri_saml`）に、この値を登録する。**
        /// **自己テストの ACS（`Saml2ResponseEndpoint`）とは別の口**である
        /// （あちらは `IsLockedDownTestEndpoints` で閉じる）。
        /// </remarks>
        public static string IdFederationSaml2ResponseEndpoint
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationSaml2ResponseEndpoint");
            }
        }

        #endregion

        #region 複数キー（上流 IdP の登録 n 件）

        /// <summary>
        /// ID 連携の上流 IdP の登録（n 件）
        /// </summary>
        /// <remarks>
        /// **読み方は `OAuth2ClientsInformation` と同じ**（net48 は JSON 文字列、net10.0 は節）。
        /// **値はすべて文字列**で、**鍵 → 属性の辞書**である。
        ///
        /// **解釈と、従来の単数キーとの互換は <see cref="IdFederationUpstreams"/> が持つ。**
        /// **ここは「設定を読むだけ」**にしてある（`Config` に判断を増やさない）。
        ///
        /// **空なら、従来の単数キーから 1〜2 件が組み立てられる**ので、
        /// **既存の配備は、このキーを書かなくても従来どおり動く。**
        /// </remarks>
        public static Dictionary<string, Dictionary<string, string>> IdFederationUpstreams
        {
            get
            {
#if NETFX
                string json = GetConfigParameter.GetConfigValue("IdFederationUpstreams");

                if (string.IsNullOrEmpty(json))
                {
                    return null;
                }

                return JsonConvert.DeserializeObject<
                    Dictionary<string, Dictionary<string, string>>>(json);
#else
                IConfigurationSection section = GetConfigParameter
                    .GetAnyConfigSection("appSettings:IdFederationUpstreams");

                if (section == null)
                {
                    return null;
                }

                return section.Get<Dictionary<string, Dictionary<string, string>>>();
#endif
            }
        }

        #endregion

        #region 単数キー（上流 IdP の登録 1 件。互換）

        #region OIDC

        /// <summary>
        /// OIDCのID連携で、上流のdiscovery（OpenID Provider Metadata）のURL
        /// </summary>
        /// <remarks>
        /// **書けば、上流の `jwks_uri` を、ここから引く**（#289 の段階 2）。
        /// **空なら `IdFederationAuthorizeEndpoint` の基底から組み立てる**
        /// （`https://host/authorize` → `https://host/.well-known/openid-configuration`）。
        ///
        /// **SAML2 側の `IdFederationSaml2MetadataUrl` と対称**である。
        /// **「相手のメタデータの在り処」は、どちらも設定で与えられる。**
        ///
        /// **組み立てでは足りない配備がある。**
        ///
        /// | | |
        /// |---|---|
        /// | **パスの下に discovery を置く OP** | `https://host/tenant/v2.0/.well-known/openid-configuration` のような形。**基底だけでは当たらない** |
        /// | 口とメタデータでホストが違う配備 | 同上 |
        ///
        /// **`iss` そのものからは引かない**（`IdFederationOidcCerFilePath` の説明）。
        /// </remarks>
        public static string IdFederationOidcDiscoveryUrl
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationOidcDiscoveryUrl");
            }
        }

        /// <summary>
        /// IDフェデレーション時に、上流の認可応答に `iss` を求めるか（単数キーの上流。RFC 9207 §2.4。#549）
        /// </summary>
        /// <remarks>
        /// **空なら、上流の Discovery の `authorization_response_iss_parameter_supported` で決める。**
        /// **true なら `iss` の無い応答を断り、false なら求めない。** 読めない値は true（`IdFederationUpstreams.OptionalBool`）。
        /// 複数の上流の登録（`IdFederationUpstreams`）では、行の `require_authorization_response_iss` に書く。
        /// </remarks>
        public static string IdFederationRequireAuthorizationResponseIss
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationRequireAuthorizationResponseIss");
            }
        }

        /// <summary>
        /// IDフェデレーション時に、単数キーの上流（OIDC・SAML2）から初めて来た利用者を作るか（#633）
        /// </summary>
        /// <remarks>
        /// **空なら作る**（以前と同じ）。**false なら作らず、事前に登録（ID の同期）した利用者だけがサインインできる。** 読めない値は false（`IdFederationUpstreams.CreateUsers`）。
        /// 複数の上流の登録（`IdFederationUpstreams`）では、行の `create_users` に書く。
        /// </remarks>
        public static string IdFederationCreateUsers
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationCreateUsers");
            }
        }

        /// <summary>
        /// IDフェデレーション時に、単数キーの上流（OIDC・SAML2）からの ID 連携でだけサインインさせる、メアドのドメイン（#639）
        /// </summary>
        /// <remarks>
        /// **空白かカンマで区切って、何件でも書ける**（完全一致。大文字小文字は区別しない）。**空なら何も変わらない**（以前と同じ）。
        /// このドメインのメアドの利用者は、**パスワード・パスキー・ROPC・外部ログインでサインインできず、ほかの上流からの ID 連携も断る**
        /// （`IdFederationUpstream.EmailDomains`）。複数の上流の登録（`IdFederationUpstreams`）では、行の `email_domains` に書く。
        /// </remarks>
        public static string IdFederationEmailDomains
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationEmailDomains");
            }
        }

        /// <summary>
        /// IDフェデレーション時の認可エンドポイント
        /// </summary>
        public static string IdFederationAuthorizeEndpoint
        {
            get
            {
                return Config.GetRenamedConfigValue("IdFederationAuthorizeEndpoint");
            }
        }

        /// <summary>
        /// IDフェデレーション時のTokenエンドポイント
        /// </summary>
        public static string IdFederationTokenEndpoint
        {
            get
            {
                return Config.GetRenamedConfigValue("IdFederationTokenEndpoint");
            }
        }

        /// <summary>
        /// IDフェデレーション時のUserInfoエンドポイント
        /// </summary>
        public static string IdFederationUserInfoEndpoint
        {
            get
            {
                return Config.GetRenamedConfigValue("IdFederationUserInfoEndpoint");
            }
        }

        /// <summary>
        /// OIDCのID連携で、上流のJWK SetのURL
        /// </summary>
        /// <remarks>
        /// **書けば、ここから直に引く**（discovery を読まない）。
        /// **空なら discovery の `jwks_uri` から引く**（`IdFederationOidcDiscoveryUrl`。#289 の段階 2）。
        ///
        /// | 順 | 鍵の出どころ | |
        /// |---|---|---|
        /// | 1 | **このキー**（上流の JWK Set） | **discovery を出さない OP でも、`kid` で引ける** |
        /// | 2 | discovery → `jwks_uri` → `kid` | **ロールオーバーに追随する** |
        /// | 3 | 設定の `.cer`（`IdFederationOidcCerFilePath`） | 1 本。倒れ先 |
        ///
        /// **`JwkSetUri` とは役が違う。**
        /// **`JwkSetUri` は「この配備の JWK Set の口」**（クライアント・サーバの共通設定）であり、
        /// **自分の `/jwkcerts` のパスとして読む**（ルート登録・discovery の `jwks_uri`）。
        /// **`jku` には使わない**（#302 で、ヘッダに `jku` を入れるのをやめた）。
        /// **上流（相手）の JWK Set は別の値**なので、このキーで持つ。
        ///
        /// > **信頼の根拠は、このキーを書いた人である**（discovery のような `issuer` の照合が無い）。
        /// > **`issuer` と結び付けたいなら、discovery（2 番目）を使うこと。**
        /// </remarks>
        public static string IdFederationJwkSetUri
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationJwkSetUri");
            }
        }

        /// <summary>
        /// OIDCのID連携で、上流の id_token の署名を検証する証明書（.cer のパス）
        /// </summary>
        /// <remarks>
        /// **空なら、従来どおり** discovery（`jwks_uri`）から引く形は、#289 の段階 2**。
        /// </remarks>
        public static string IdFederationOidcCerFilePath
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationOidcCerFilePath");
            }
        }

        #endregion

        #region SAML2

        /// <summary>
        /// SAML2のID連携で、上流のメタデータ（EntityDescriptor）のURL
        /// </summary>
        /// <remarks>
        /// **書けば、上流の SSO の口と署名証明書を、ここから引く**（#291）。
        /// **空なら従来どおり**（`IdFederationSaml2RequestEndpoint` と
        /// `IdFederationSaml2CerFilePath` を読む）。**引けなかったときも、そちらに倒れる。**
        ///
        /// | メタデータから引くもの | 設定で与える形（従来） |
        /// |---|---|
        /// | `SingleSignOnService`（HTTP-Redirect）の `Location` | `IdFederationSaml2RequestEndpoint` |
        /// | `KeyDescriptor use="signing"` の証明書 | `IdFederationSaml2CerFilePath` |
        ///
        /// **`entityID` は引かない。** **`IdFederationSaml2IssuerId` と照合する**ために使う
        /// （**一致しなければ、メタデータの値を使わない**）。
        /// **自分の ACS（`IdFederationSaml2ResponseEndpoint`）も、設定のまま**である。
        ///
        /// **SAML2 には、メタデータの既知のパスが無い**（OIDC の `/.well-known/…` に当たるものが無い）。
        /// **だから、OIDC 側（#289）のように口の URL から組み立てる形にはしていない** —
        /// **URL を設定で与える。**
        /// </remarks>
        public static string IdFederationSaml2MetadataUrl
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationSaml2MetadataUrl");
            }
        }

        //  **上の 3 本は OIDC 用である。** ここは SAML2 用で、別に持つ。
        //
        //  **OIDC と SAML2 で、要る設定の数が違う。**
        //    OIDC は口が 3 つ（authorize / token / userinfo）あり、鍵は discovery から引ける前提。
        //    SAML2 は口が 1 つ（SSO）で、**鍵と EntityID を設定で与える**（#286）。
        //
        //  **足りなければ、SAML2 の ID 連携は無効**（`IdFederationUpstream.IsUsable`）。
        //    **導線（サインイン画面のボタン）も出さない。**
        //    **押しても成立しないボタンを出さないため**である。

        /// <summary>
        /// SAML2のID連携で、AuthnRequestを送る先（上流IdPのSSOの口）
        /// </summary>
        /// <remarks>
        /// **上流の `/samlmetadata` の `SingleSignOnService`（HTTP-Redirect）の値**である。
        /// </remarks>
        public static string IdFederationSaml2RequestEndpoint
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationSaml2RequestEndpoint");
            }
        }

        /// <summary>
        /// SAML2のID連携で、期待する上流のIssuer（EntityID）
        /// </summary>
        /// <remarks>
        /// **上流の `/samlmetadata` の `entityID` の値**である。
        /// **OIDC の `SpRp_Issuer` に当たるもの**だが、**あちらは Open棟梁 の設定**なので分けてある。
        /// </remarks>
        public static string IdFederationSaml2IssuerId
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationSaml2IssuerId");
            }
        }

        /// <summary>
        /// SAML2のID連携で、上流の署名を検証する証明書（.cer のパス）
        /// </summary>
        /// <remarks>
        /// **上流の `/samlmetadata` の `KeyDescriptor use="signing"` の証明書**である。
        ///
        /// **`SpRp_RsaCerFilePath` は使わない。**
        /// **以前は、この配備の「自分の証明書」として読まれていた**（`/samlmetadata` の広告・`JwkSet.json` の素・検証の控え）。
        /// **いまは `RsaCerFilePath` で読む**が、**空なら今も `SpRp_RsaCerFilePath` を読む**（#339）。
        /// **自己テスト（相手が自分）の証明書でもある**ので、**上流のものに差し替えると、そちらが壊れる**（`CmnSaml2Response` の説明）。
        /// </remarks>
        public static string IdFederationSaml2CerFilePath
        {
            get
            {
                return GetConfigParameter.GetConfigValue("IdFederationSaml2CerFilePath");
            }
        }

        #endregion

        #endregion
    }
}