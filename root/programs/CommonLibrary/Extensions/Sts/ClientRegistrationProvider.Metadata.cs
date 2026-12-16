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
//* クラス名        ：ClientRegistrationProvider
//* クラス日本語名  ：動的クライアント登録（RFC 7591）の metadata の検査
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/26  玄人 幸道         新規（ClientRegistrationProvider.cs から partial に分割。#294）
//*  2026/10/30  玄人 幸道         動的登録で device_code × private_key_jwt を断らない（両方の口が受けるようにした。#294）
//*  2026/11/01  玄人 幸道         登録された鍵・JWT のクレームの読み出しを Util/Sts/JwtUtil から呼ぶ（#321）
//*  2026/11/06  玄人 幸道         Open棟梁 の OAuth2AndOIDCConst に在る名前は、そちらを使うようにした（OpenTouryo#663。#337）
//*  2026/11/08  玄人 幸道         プロファイルを強制する 4 つのメタデータを受けるようにした（#346 の段階 1）
//*  2026/11/12  玄人 幸道         sector_identifier_uri の中身に redirect_uris がすべて在るかを確かめるようにした（OIDC Registration 1.0 §5。#364）
//*  2026/11/13  玄人 幸道         authorization_signed_response_alg を受ける（JARM §3。#370）
//*  2026/11/18  玄人 幸道         登録の検査で、jwks_uri・sector_identifier_uri の行き先のアドレスも見るようにした（#376）
//*  2026/11/19  玄人 幸道         動的登録で request_uris を受けるようにした（https と行き先のアドレスを確かめる。#374）
//*  2026/11/24  玄人 幸道         client_name を、画面に出す名前の列に入れるようにした（#430）
//*  2026/11/25  玄人 幸道         ログアウトの登録項目（post_logout_redirect_uris・frontchannel_logout_uri・backchannel_logout_uri・*_session_required）を受けるようにした（#426）
//*  2026/11/25  玄人 幸道         post_logout_redirect_uris を https（ループバックは http）に限り、ログアウトの URL のフラグメントと、frontchannel_logout_uri の redirect_uris との同一オリジンを確かめるようにした（#426）
//*  2026/11/27  玄人 幸道         redirect_uris を、整形された絶対 URI に限り、file のスキームを断るようにした（Linux で相対パスが通っていた。#437）
//*  2026/11/27  玄人 幸道         redirect_uris は ASCII の印字できる文字だけを受ける（符号化していない非 ASCII で、net48 と net10.0 の結果が分かれたため。#437）
//*  2026/12/03  玄人 幸道         URI の項目を Open棟梁 の UriOperator.TryCreateAbsoluteUri で読み、redirect_uris 以外は http・https に限るようにした（OpenTouryo#728。#459）
//*  2026/12/16  玄人 幸道         id_token・JARM の署名の alg は、鍵を設定したものだけ受けるようにした（#571）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.ViewModels;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Collections.Generic;
using System.Linq;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.FastReflection;
using Touryo.Infrastructure.Public.Security.Jwt;
using Touryo.Infrastructure.Public.Str;

namespace MultiPurposeAuthSite.Extensions.Sts
{
    /// <summary>ClientRegistrationProvider（metadata の検査）</summary>
    public static partial class ClientRegistrationProvider
    {
        #region 検査

        /// <summary>要求のメタデータを検査して、保存する形にする</summary>
        /// <param name="metadata">要求の JSON</param>
        /// <param name="model">保存する形（出力）</param>
        /// <param name="code">誤りのコード（RFC 7591 §3.2.2）</param>
        /// <param name="description">誤りの説明</param>
        /// <returns>通してよいなら true</returns>
        /// <remarks>
        /// **知らないメタデータは無視する**（RFC 7591 §3.2.1 が認めている）。
        /// **ただし、無視すると黙って弱くなるものは断る**（`jwks` / `jwks_uri` /
        /// `token_endpoint_auth_method`）。
        ///
        /// **`software_statement` は、一番先に見る。**
        /// **主張を本文へ重ねてから、以降の検査にかける** —
        /// **statement が主張した値も、同じ検査を通る**
        /// （**署名が付いていても、この配備が扱えない値は通さない**）。
        /// </remarks>
        private static bool Validate(
            JObject metadata, ManageAddSaml2OAuth2DataViewModel model,
            out string code, out string description)
        {
            code = OAuth2AndOIDCConst.invalid_client_metadata;
            description = "";

            // 以下、全て登録するClientに関する内容の検査

            #region software_statement（RFC 7591 §2.3 / §3.1.1）

            //  **署名付きの添え状を検証し、主張されたメタデータを本文へ重ねる。**
            //    **statement が勝つ**（§2.3 は MUST）。**以降の検査は、重ねた後の値で行う。**
            //
            //  **`POST` も `PUT` も、ここを通る**（**検査は 1 か所**）。
            //    **黙って無視してはならない** — **クライアントは「主張した内容で登録された」と考える。**
            SoftwareStatementProvider.Result statement =
                SoftwareStatementProvider.Apply(metadata, out description);

            if (statement == SoftwareStatementProvider.Result.Invalid)
            {
                code = OAuth2AndOIDCConst.invalid_software_statement;
                return false;
            }

            if (statement == SoftwareStatementProvider.Result.Unapproved)
            {
                code = OAuth2AndOIDCConst.unapproved_software_statement;
                return false;
            }

            //  **statement を必須にしている配備では、添えていない登録を断る。**
            //
            //  **`PUT` にも効く。** **効かせないと、`PUT` で statement を省いて
            //    「主張されていた値」を自分の値に書き換えられる**
            //    （**statement は保管しないので、省かれたことしか分からない**）。
            //
            //  **コードは `invalid_client_metadata`**（上で設定済み）。
            //    **提示されていないものを「approved でない」とは言えない** —
            //    **必須の項目が無い**のだから、メタデータの不備である。
            if (statement == SoftwareStatementProvider.Result.None
                && Config.RequireSoftwareStatement)
            {
                description = "This deployment requires a software_statement.";
                return false;
            }

            #endregion

            #region jwks / jwks_uri（RFC 7591 §2）

            //  **両方を入れてはならない**（RFC 7591 §2 の MUST NOT）。
            //    **どちらの鍵で認証するのかが決まらない**ので、断る。
            //    **`software_statement` を重ねた後で見る** — **statement が片方を主張したときも、同じ検査を通す。**
            if (ClientRegistrationProvider.Has(metadata, Const.ClientJwks)
                && !string.IsNullOrEmpty(
                    ClientRegistrationProvider.GetString(metadata, OAuth2AndOIDCConst.jwks_uri)))
            {
                description = "The jwks and jwks_uri must not both be present.";
                return false;
            }

            //  **`jwks_uri`（鍵を URL から引く）**。
            //    **鍵の入れ替えを、登録を直さずにできる**ようにするための項目である。
            //
            //  **要求の経路では取りに行かない**（`CmnEndpoints.ClientAuthentication` は
            //    `static bool` で、`/token` などから同期で呼ばれる）。
            //    **取りに行くのは、この口と背景である**
            //    （`WarmUpJwksUriAsync` / `RemoteJwkSetStore.RefillInBackground`）。
            if (!ClientRegistrationProvider.SetUri(metadata, OAuth2AndOIDCConst.jwks_uri,
                Const.MaxLengthOfUri, v => model.JwksUri = v, ref description))
            {
                return false;
            }

            if (!string.IsNullOrEmpty(model.JwksUri))
            {
                //  **平文の HTTP では受けない** — **鍵そのものを差し替えられる**
                //    （**署名の検証鍵なので、差し替えられればクライアント認証が破れる**）。
                //    **ループバックだけは許す**（RFC 8252 §7.3 と同じ扱い。開発と試験のため）。
                //  **行き先のアドレスも見る**（内部のアドレスは断る。ループバックの `http` は設定で開けたときだけ。#376）。
                //    **スキームと行き先は、同じ文言で断る**（どちらで断ったかを返すと、登録の口が内部の名前解決を確かめる道具になる）。
                if (!RemoteJwkSetStore.IsUsableKeySource(model.JwksUri)
                    || !OutboundUrlPolicy.IsAllowed(model.JwksUri))
                {
                    description = "The jwks_uri must use https and must not point to an internal address.";
                    return false;
                }

                //  **読めないものは、ここで断る** —
                //    **後から黙って `private_key_jwt` が通らなくなるより、
                //    登録のその場で分かる方が良い。**
                //
                //  **取りに行ったのは、この口の手前である**（`WarmUpJwksUriAsync`）。
                //    **`software_statement` が主張した `jwks_uri` も温めてある。**
                //    **あちらは署名を検証しないで読む**が、
                //    **行き先の範囲は本文と同じ**であり、**ここ（検証済み）が信頼を決める。**
                if (!RemoteJwkSetStore.HasKeysInCache(model.JwksUri))
                {
                    description = "The jwks_uri could not be read.";
                    return false;
                }
            }

            #endregion

            #region クライアント認証の方法と、その材料

            //  **方法は 1 つ**（RFC 7591 §2）。**既知でない値は拒否する**
            //    （#224 と同じ方針。「一番厳しいものに倒す」はしない）。
            //
            //  **空（省略）は `client_secret_basic` / `client_secret_post`**（RFC 7591 §2 の既定）。
            //    **列も空のまま**にして、**`AllowsAuthMethod` が暗黙に許す。**
            string authMethod = ClientRegistrationProvider.GetString(
                metadata, OAuth2AndOIDCConst.token_endpoint_auth_method);

            if (!string.IsNullOrEmpty(authMethod)
                && Array.IndexOf(CmnEndpoints.TokenEndpointAuthMethods, authMethod) < 0)
            {
                description = string.Format(
                    "The token_endpoint_auth_method ({0}) is not supported by this deployment.",
                    authMethod);
                return false;
            }

            model.TokenEndpointAuthMethod = authMethod;

            //  **`jwks`（RFC 7517 §5 の JWK Set）を、鍵の 2 列に移す。**
            //    **列は「JWK 1 本」**なので、**RSA 1 本 ＋ EC 1 本まで**である。
            if (ClientRegistrationProvider.Has(metadata, Const.ClientJwks))
            {
                if (!ClientRegistrationProvider.ParseJwks(
                    metadata, model, out description))
                {
                    return false;
                }
            }

            //  **mTLS の Subject DN**（RFC 8705 §2.1.2）。
            //    **照合は `x509.Subject` との完全一致**である（`CmnEndpoints.ClientAuthentication`）。
            string subjectDn = ClientRegistrationProvider.GetString(
                metadata, OAuth2AndOIDCConst.tls_client_auth_subject_dn);

            if (!string.IsNullOrEmpty(subjectDn))
            {
                //  **列の幅と同じ**（`TlsClientAuthSubjectDn` は 512）。
                if (Const.MaxLengthOfUri < subjectDn.Length)
                {
                    description = "The tls_client_auth_subject_dn is too long.";
                    return false;
                }

                model.TlsClientAuthSubjectDn = subjectDn;
            }

            //  **`client_assertion` の alg を絞る**（#262 の列。OIDC Registration 1.0 §2）。
            //    **空なら絞らない**（登録された鍵で順に試す）。
            string authSigningAlg = ClientRegistrationProvider.GetString(
                metadata, Const.ClientTokenEndpointAuthSigningAlg);

            if (!string.IsNullOrEmpty(authSigningAlg))
            {
                if (Array.IndexOf(
                    CmnEndpoints.TokenEndpointAuthSigningAlgs, authSigningAlg) < 0)
                {
                    description = string.Format(
                        "The token_endpoint_auth_signing_alg ({0}) is not supported "
                        + "by this deployment.", authSigningAlg);
                    return false;
                }

                model.TokenEndpointAuthSigningAlg = authSigningAlg;
            }

            //  **方法に必要な材料が無ければ、登録を断る**（**認証できない登録を作らない**）。
            //    **黙って作ると、クライアントは「登録した方法で認証できる」と考えるが、
            //    永久に通らない。** **`PUT` でも同じ**（材料は毎回送ること）。
            //
            //  **`jwks_uri` も材料である。**
            //    **鍵は URL の先に在る** — **ここを数えないと、
            //    `jwks_uri` だけを送った登録が断られる。**
            if (authMethod == OAuth2AndOIDCEnum.AuthMethods.private_key_jwt.ToStringByEmit()
                && string.IsNullOrEmpty(model.JwkRsaPublickey)
                && string.IsNullOrEmpty(model.JwkECDsaPublickey)
                && string.IsNullOrEmpty(model.JwksUri))
            {
                description = "The token_endpoint_auth_method private_key_jwt requires "
                    + "jwks or jwks_uri.";
                return false;
            }

            if (authMethod == OAuth2AndOIDCEnum.AuthMethods.tls_client_auth.ToStringByEmit()
                && string.IsNullOrEmpty(model.TlsClientAuthSubjectDn))
            {
                description = "The token_endpoint_auth_method tls_client_auth requires "
                    + "tls_client_auth_subject_dn.";
                return false;
            }

            #endregion

            #region grant_types / response_types

            //  **RFC 7591 §2 の既定** : `grant_types` は `authorization_code`、
            //    `response_types` は `code`。
            //
            //  **既定を書き込むのは、ここ（動的登録）だけである。**
            //    **既存の登録（列が空）に当てはめてはならない** —
            //    **当てはめると「`authorization_code` 以外が通らなくなる」破壊になる。**
            List<string> grantTypes = ClientRegistrationProvider.GetStrings(metadata, Const.ClientGrantTypes);
            List<string> responseTypes = ClientRegistrationProvider.GetStrings(metadata, Const.ClientResponseTypes);

            if (grantTypes.Count == 0)
            {
                grantTypes = new List<string>() { OAuth2AndOIDCConst.AuthorizationCodeGrantType };
            }

            if (responseTypes.Count == 0)
            {
                responseTypes = new List<string>() { OAuth2AndOIDCConst.AuthorizationCodeResponseType };
            }

            //  **この配備が扱うグラントか**（Discovery の `grant_types_supported` と同じ一覧）。
            //    **動的登録のための細い道（`client_credentials`）は、登録では受け付けない。**
            List<string> supportedGrantTypes = CmnEndpoints.SupportedGrantTypes(false);

            foreach (string grantType in grantTypes)
            {
                if (!supportedGrantTypes.Contains(grantType))
                {
                    description = string.Format(
                        "The grant_type ({0}) is not supported by this deployment.", grantType);
                    return false;
                }
            }

            //  **この配備が扱う response_type か。**
            List<string> supportedResponseTypes = CmnEndpoints.SupportedResponseTypes();

            foreach (string responseType in responseTypes)
            {
                if (!supportedResponseTypes.Any(
                    x => ClientRegistrationProvider.IsSameTypeSet(x, responseType)))
                {
                    description = string.Format(
                        "The response_type ({0}) is not supported by this deployment.", responseType);
                    return false;
                }
            }

            //  **`grant_types` と `response_types` の対応**（RFC 7591 §2 の表）。
            //    **`code` を使うなら `authorization_code`、`token` / `id_token` を使うなら
            //    `implicit` が要る。** **片方だけ登録すると、使えない組み合わせになる。**
            bool usesCode = responseTypes.Any(x => ClientRegistrationProvider
                .Elements(x).Contains(OAuth2AndOIDCConst.AuthorizationCodeResponseType));

            bool usesToken = responseTypes.Any(x => ClientRegistrationProvider.Elements(x).Any(
                e => e == OAuth2AndOIDCConst.ImplicitResponseType
                || e == OAuth2AndOIDCConst.IDToken));

            if (usesCode && !grantTypes.Contains(OAuth2AndOIDCConst.AuthorizationCodeGrantType))
            {
                description = "The response_type code requires the authorization_code grant_type.";
                return false;
            }

            if (usesToken && !grantTypes.Contains(OAuth2AndOIDCConst.ImplicitGrantType))
            {
                description = "The response_type token / id_token requires the implicit grant_type.";
                return false;
            }

            //  **列に入れる形**（空白区切り。**要素の中の空白は `+` にする**）。
            model.GrantTypes = string.Join(" ", grantTypes);
            model.ResponseTypes = string.Join(" ", responseTypes.Select(
                x => string.Join("+", ClientRegistrationProvider.Elements(x))));

            if (Const.MaxLengthOfTypeList < model.GrantTypes.Length
                || Const.MaxLengthOfTypeList < model.ResponseTypes.Length)
            {
                description = "The grant_types / response_types are too long.";
                return false;
            }

            //  **デバイス フロー × `private_key_jwt` は、断らない**（#294）。
            //    **以前は RFC 8628 の口（`/device_authz` と `/token`）が `client_assertion` を読んでおらず、
            //    その組み合わせでは永久に認証できなかったので、登録の時点で断っていた。**
            //    **いまは両方の口が受ける**（`CmnEndpoints.DeviceAuthZClientAuthentication`）。

            #endregion

            #region redirect_uris / scope

            #region redirect_uris

            List<string> redirectUris = ClientRegistrationProvider.GetStrings(metadata, OAuth2AndOIDCConst.redirect_uris);

            if (usesCode || usesToken)
            {
                //  **折り返し先を使う経路なら、必須**（OIDC DCR 1.0 §2）。
                if (redirectUris.Count == 0)
                {
                    code = OAuth2AndOIDCConst.invalid_redirect_uri;
                    description = "redirect_uris is required.";
                    return false;
                }
            }

            foreach (string redirectUri in redirectUris)
            {
                if (!ClientRegistrationProvider.IsValidRedirectUri(redirectUri))
                {
                    code = OAuth2AndOIDCConst.invalid_redirect_uri;
                    description = string.Format(
                        "The redirect_uri ({0}) must be an absolute URI without a fragment.",
                        redirectUri);
                    return false;
                }
            }

            string uriList = string.Join(" ", redirectUris);

            if (Const.MaxLengthOfUriList < uriList.Length)
            {
                code = OAuth2AndOIDCConst.invalid_redirect_uri;
                description = "The redirect_uris are too long.";
                return false;
            }

            //  **列は `response_type` で分かれている**ので、使う経路の列に入れる
            //    （`Helper.GetClientsRedirectUriList` が、`code` は `RedirectUriCode`、
            //    それ以外は `RedirectUriToken` を引く）。
            //    **両方を使う登録（Hybrid）では、同じ値を両方に入れる。**
            if (usesCode)
            {
                model.RedirectUriCode = uriList;
            }

            if (usesToken)
            {
                model.RedirectUriToken = uriList;
            }

            #endregion

            #region sector_identifier_uri（OIDC Registration 1.0 §5。#364）

            //  **中身（JSON の配列）に、登録する `redirect_uris` がすべて含まれていることを確かめる**（§5 の MUST）。
            //    **確かめずに受けると、別の RP のホストを名乗れる**（Sector をそのホストにすると、
            //    その RP と同じ pairwise の `sub` を得られる。OIDC Core 1.0 §8.1）。
            //  **取りに行ったのは、この口の手前である**（`WarmUpSectorIdentifierUriAsync`）。
            //    **`software_statement` が主張した値も、重ねた後のここで同じ検査を通る。**
            //  **合わなければ `invalid_client_metadata`**（§5 は「登録を断る」。Conformance Suite もこのコードを見る）。
            string sectorIdentifierUri = "";

            if (!ClientRegistrationProvider.SetUri(metadata, Const.ClientSectorIdentifierUri,
                Const.MaxLengthOfUri, v => sectorIdentifierUri = v, ref description))
            {
                return false;
            }

            if (!string.IsNullOrEmpty(sectorIdentifierUri))
            {
                //  **行き先のアドレスも見る**（#376。`jwks_uri` と同じ）。
                if (!SectorIdentifierProvider.IsUsable(sectorIdentifierUri))
                {
                    description = "The sector_identifier_uri must use https and must not point to an internal address.";
                    return false;
                }

                //  **ホスト名は、接頭辞を付けて Sector の列（256 文字）に入る長さまで**（`Const.MaxLengthOfSectorHost`）。
                if (Const.MaxLengthOfSectorHost < new Uri(sectorIdentifierUri).Host.Length)
                {
                    description = "The host of the sector_identifier_uri is too long.";
                    return false;
                }

                //  **`redirect_uris` の無い登録では受けない**（client_credentials・ROPC だけの登録など）。
                //    **突き合わせる値が無いと、§5 の確認（ホストが、その登録の `redirect_uris` を並べて置いたか）が成り立たず、**
                //    **中身が文字列の配列でありさえすれば、そのホストを Sector にできてしまう**（別モデルのレビューの指摘）。
                if (redirectUris.Count == 0)
                {
                    description = "The sector_identifier_uri requires redirect_uris.";
                    return false;
                }

                string[] listed = SectorIdentifierProvider.GetFetched(sectorIdentifierUri);

                //  **読めない・含まれていないは、同じ文言で断る**（取りに行った結果を、応答で撃ち分けない。
                //    **読めたかどうかを返すと、登録の口が「その URL が読めるか」を確かめる道具になる**）。
                //  **比べ方は完全一致**（認可要求の `redirect_uri` と同じ。OIDC Core 1.0 §3.1.2.1）。
                if (listed == null
                    || redirectUris.Any(u => !listed.Contains(u, StringComparer.Ordinal)))
                {
                    description = "The sector_identifier_uri must be a JSON array that includes all the redirect_uris.";
                    return false;
                }

                //  **確かめた値だけを保存する**（pairwise の Sector に使う。`PPIDExtension.GetSector`。OIDC Core 1.0 §8.1）。
                model.SectorIdentifierUri = sectorIdentifierUri;
            }

            #endregion

            #region request_uris（OIDC Registration 1.0 §2。#374）

            //  **認可要求の `request_uri` に使ってよい外部の URL**（OIDC Core 1.0 §6.2）。**ここに無い URL は取りに行かない。**
            //    **OP が取りに行く URL なので、`jwks_uri`・`sector_identifier_uri` と同じく、`https` と行き先のアドレスを確かめる**（#376）。
            //    **登録のときは取りに行かない**（中身は、認可要求のたびに変わってよい）。
            //  **`#` から後ろは、比べるときに除く**（§2 は、RP がキャッシュのために付けてよいとする）。**登録の値は、そのまま保存する。**
            List<string> requestUris = ClientRegistrationProvider.GetStrings(metadata, Const.ClientRequestUris);

            if (Const.MaxCountOfRequestUris < requestUris.Count)
            {
                description = string.Format("The request_uris must not have more than {0} entries.", Const.MaxCountOfRequestUris);
                return false;
            }

            foreach (string requestUri in requestUris)
            {
                //  **http・https の絶対 URI だけ**（`SetUri` と同じ読み方。#459）。
                if (Const.MaxLengthOfUri < requestUri.Length
                    || !ClientRegistrationProvider.IsHttpOrHttpsUri(requestUri))
                {
                    description = "Each request_uri must be an absolute http or https URI.";
                    return false;
                }

                //  **スキームと行き先は、同じ文言で断る**（`jwks_uri` と同じ理由）。
                if (!OutboundUrlPolicy.IsAllowed(requestUri))
                {
                    description = "Each request_uri must use https and must not point to an internal address.";
                    return false;
                }
            }

            model.RequestUris = (requestUris.Count == 0) ? null : string.Join(" ", requestUris);

            if (Const.MaxLengthOfRequestUris < (model.RequestUris ?? "").Length)
            {
                description = "The request_uris are too long.";
                return false;
            }

            #endregion

            #region ログアウトの登録項目（RP-Initiated・Front-Channel・Back-Channel Logout 1.0。#426）

            //  **3 つとも、OIDC の動的登録のメタデータ**である（RP-Initiated Logout 1.0 §3.1・Front-Channel Logout 1.0 §2・Back-Channel Logout 1.0 §2.2）。
            //    **以前は「RFC 7591 のメタデータではない」として受けなかった**（#310）が、**原典と合わなかった**ので受ける（#426）。
            //    **確かめ方は、管理画面・設定ファイルから入れた値を使う側と同じにする。**

            //  **`post_logout_redirect_uris`**（§3.1。配列）。**n 件を空白区切りで持つ**（`redirect_uris` と同じ形。#426）。
            //    **照合は完全一致**（`CmnLogoutEndpoint`）なので、**`redirect_uris` と同じく、絶対 URI でフラグメントを持たない値だけ受ける。**
            //    **さらに `https` か、ループバックの `http` に限る**（#426。**Front-Channel Logout の画面が、リンクと `meta refresh` に出す**ので、
            //    `javascript:` などを登録させない。画面の側でも絞る：`FrontChannelLogout.ToContinueUrl`）。
            //    **空白も断る**（空白区切りで持つので、読むときに別の要素に割れる）。
            List<string> postLogoutRedirectUris = ClientRegistrationProvider.GetStrings(
                metadata, Const.ClientPostLogoutRedirectUris);

            foreach (string postLogoutRedirectUri in postLogoutRedirectUris)
            {
                if (!ClientRegistrationProvider.IsValidRedirectUri(postLogoutRedirectUri)
                    || !RemoteJwkSetStore.IsUsableKeySource(postLogoutRedirectUri)
                    || postLogoutRedirectUri.Any(char.IsWhiteSpace))
                {
                    description = string.Format(
                        "The post_logout_redirect_uri ({0}) must be an absolute https URI without a fragment.",
                        postLogoutRedirectUri);
                    return false;
                }
            }

            model.PostLogoutRedirectUri = (postLogoutRedirectUris.Count == 0)
                ? null : string.Join(" ", postLogoutRedirectUris);

            if (Const.MaxLengthOfUriList < (model.PostLogoutRedirectUri ?? "").Length)
            {
                description = "The post_logout_redirect_uris are too long.";
                return false;
            }

            //  **`frontchannel_logout_uri`**（Front-Channel Logout 1.0 §2）。**利用者のブラウザが `iframe` で開く URL。**
            //    **`https` を求め、ループバックの `http` だけ許す**（開く側の `FrontChannelLogout` と同じ規則）。
            string frontChannelLogoutUri = "";

            if (!ClientRegistrationProvider.SetUri(metadata, Const.ClientFrontChannelLogoutUri,
                Const.MaxLengthOfUri, v => frontChannelLogoutUri = v, ref description))
            {
                return false;
            }

            if (!string.IsNullOrEmpty(frontChannelLogoutUri)
                && !RemoteJwkSetStore.IsUsableKeySource(frontChannelLogoutUri))
            {
                description = "The frontchannel_logout_uri must use https.";
                return false;
            }

            //    **フラグメントを持たない**（§2 の MUST NOT。`iss`・`sid` をクエリに足すので、フラグメントの後ろに付いて RP に届かない）。
            //    **スキーム・ホスト・ポートが、登録した `redirect_uris` のどれかと同じ**（§2 の MUST。#426）。
            //    **RP が、関係の無いサイトを OP の画面の `iframe` に開かせない。** **管理画面・構成ファイルの値は確かめない**（配備の管理者が決める値）。
            if (!string.IsNullOrEmpty(frontChannelLogoutUri)
                && ClientRegistrationProvider.HasFragment(frontChannelLogoutUri))
            {
                description = "The frontchannel_logout_uri must not have a fragment.";
                return false;
            }

            if (!string.IsNullOrEmpty(frontChannelLogoutUri)
                && !redirectUris.Any(r => ClientRegistrationProvider.IsSameOrigin(r, frontChannelLogoutUri)))
            {
                description = "The scheme, host and port of the frontchannel_logout_uri must be the same as one of the redirect_uris.";
                return false;
            }

            model.FrontChannelLogoutUri = string.IsNullOrEmpty(frontChannelLogoutUri) ? null : frontChannelLogoutUri;

            //  **`backchannel_logout_uri`**（Back-Channel Logout 1.0 §2.2）。**OP が `logout_token` を POST する先。**
            //    **登録する側が、OP に要求を出させる先を決められる**ので、**`jwks_uri`・`request_uris` と同じく、`https` と行き先のアドレスを確かめる**（`OutboundUrlPolicy`。#376）。
            //    **送るときも、動的登録したクライアントへは、接続の時点のアドレスを確かめる HttpClient で送る**（`BackChannelLogout`。#426）。
            string backChannelLogoutUri = "";

            if (!ClientRegistrationProvider.SetUri(metadata, Const.ClientBackChannelLogoutUri,
                Const.MaxLengthOfUri, v => backChannelLogoutUri = v, ref description))
            {
                return false;
            }

            if (!string.IsNullOrEmpty(backChannelLogoutUri)
                && !OutboundUrlPolicy.IsAllowed(backChannelLogoutUri))
            {
                //  **スキームと行き先は、同じ文言で断る**（`jwks_uri` と同じ理由）。
                description = "The backchannel_logout_uri must use https and must not point to an internal address.";
                return false;
            }

            //    **フラグメントを持たない**（§2.2 の MUST NOT。#426）。
            if (!string.IsNullOrEmpty(backChannelLogoutUri)
                && ClientRegistrationProvider.HasFragment(backChannelLogoutUri))
            {
                description = "The backchannel_logout_uri must not have a fragment.";
                return false;
            }

            model.BackChannelLogoutUri = string.IsNullOrEmpty(backChannelLogoutUri) ? null : backChannelLogoutUri;

            //  **`frontchannel_logout_session_required`・`backchannel_logout_session_required`**（真偽値）。**受けるが、持たない** —
            //    **この実装は、どちらの通知にも必ず `iss` と `sid` を付ける**ので、true でも false でも仕様を満たす（Discovery は `*_session_supported` を true で広告している）。
            //    **真偽値でなければ断る**（#346 の 4 つと同じ）。
            if (!ClientRegistrationProvider.GetFlag(metadata,
                    Const.ClientFrontChannelLogoutSessionRequired, out _, ref description)
                || !ClientRegistrationProvider.GetFlag(metadata,
                    Const.ClientBackChannelLogoutSessionRequired, out _, ref description))
            {
                return false;
            }

            #endregion

            #region scope

            List<string> scopes = OAuth2AndOIDCSpec.ToDistinctList(
                ClientRegistrationProvider.GetString(metadata, OAuth2AndOIDCConst.scope));

            if (0 < scopes.Count)
            {
                List<string> supportedScopes = Helper.GetScopesSupported();

                foreach (string scope in scopes)
                {
                    //  **自分と同じ強さの scope を、自分で配らせない。**
                    //  **`client_registration` は「クライアント登録を作れる」権限**であり、
                    //    **動的登録で付けられるようにすると、権限を際限なく増やせる。**
                    //    **配るのは、管理画面か構成ファイルからだけ**にする。
                    //  **`auth`（同意画面を出さない）も同じ**（#294）。
                    //    **自分で登録できると、同意画面を飛ばすかをクライアントが決めることになる。**
                    if (scope == Const.ScopeClientRegistration
                        || scope == OAuth2AndOIDCConst.Scope_Auth)
                    {
                        description = string.Format(
                            "The scope ({0}) cannot be granted by the dynamic client registration.",
                            scope);
                        return false;
                    }

                    if (!supportedScopes.Contains(scope))
                    {
                        description = string.Format(
                            "The scope ({0}) is not supported by this deployment.", scope);
                        return false;
                    }
                }

                model.Scopes = string.Join(" ", scopes);

                if (Const.MaxLengthOfScopeList < model.Scopes.Length)
                {
                    description = "The scope is too long.";
                    return false;
                }
            }

            #endregion

            #endregion

            #region その他（保存して返すだけ）

            if (!ClientRegistrationProvider.SetUri(metadata, Const.ClientUri,
                Const.MaxLengthOfUri, v => model.ClientUri = v, ref description)
                || !ClientRegistrationProvider.SetUri(metadata, Const.ClientLogoUri,
                    Const.MaxLengthOfUri, v => model.LogoUri = v, ref description)
                || !ClientRegistrationProvider.SetUri(metadata, Const.ClientTosUri,
                    Const.MaxLengthOfUri, v => model.TosUri = v, ref description)
                || !ClientRegistrationProvider.SetUri(metadata, Const.ClientPolicyUri,
                    Const.MaxLengthOfUri, v => model.PolicyUri = v, ref description))
            {
                return false;
            }

            model.Contacts = string.Join(" ",
                ClientRegistrationProvider.GetStrings(metadata, Const.ClientContacts));

            //  **`client_name` は、画面に出す名前の列に入れる**（#430。OIDC Registration 1.0 §2）。
            //    **`ClientName`（識別の名前）には入れない** — **そちらは所有者の利用者名**（`Create`）。
            //    **人が読む文字列だけを受ける**（RFC 7591 §2）。**画面に出すので、次は断る**（#430 の別モデルのレビューの指摘）：
            //    **文字列でない値**（オブジェクト・配列・数値を JSON のまま名前にしない）、
            //    **制御文字・書式文字・行と段落の区切り**（改行・RLO・幅ゼロの文字などで、画面の表示を偽る。`ClientDisplay.HasInvisibleCharacter`）。**空白だけは「無い」にする。**
            if (ClientRegistrationProvider.Has(metadata, Const.ClientName)
                && metadata[Const.ClientName].Type != JTokenType.String
                && metadata[Const.ClientName].Type != JTokenType.Null)
            {
                description = "The client_name must be a string.";
                return false;
            }

            string clientName = ClientRegistrationProvider.GetString(metadata, Const.ClientName).Trim();

            if (Const.MaxLengthOfClientDisplayName < clientName.Length)
            {
                description = "The client_name is too long.";
                return false;
            }

            if (MultiPurposeAuthSite.Util.Sts.ClientDisplay.HasInvisibleCharacter(clientName))
            {
                description = "The client_name must not contain control characters.";
                return false;
            }

            model.ClientDisplayName = (clientName.Length == 0) ? null : clientName;

            model.SoftwareId = ClientRegistrationProvider.GetString(metadata, Const.ClientSoftwareId);
            model.SoftwareVersion = ClientRegistrationProvider.GetString(metadata, Const.ClientSoftwareVersion);

            if (Const.MaxLengthOfContacts < (model.Contacts ?? "").Length
                || Const.MaxLengthOfSoftwareId < (model.SoftwareId ?? "").Length
                || Const.MaxLengthOfSoftwareVersion < (model.SoftwareVersion ?? "").Length)
            {
                description = "The contacts / software_id / software_version are too long.";
                return false;
            }

            #endregion

            #region OIDC の登録項目（既に列が在るもの）

            //  **`subject_type`**（OIDC DCR 1.0 §2）。**扱う値は public / pairwise**（OIDC Core §8）。
            string subjectType = ClientRegistrationProvider.GetString(metadata, Const.ClientSubjectType);

            if (!string.IsNullOrEmpty(subjectType))
            {
                if (subjectType != OAuth2AndOIDCEnum.SubjectTypes.@public.ToStringByEmit()
                    && subjectType != OAuth2AndOIDCEnum.SubjectTypes.pairwise.ToStringByEmit())
                {
                    description = string.Format(
                        "The subject_type ({0}) is not supported.", subjectType);
                    return false;
                }

                model.SubjectTypes = subjectType;
            }

            //  **`id_token_signed_response_alg`**（列は #129 で足してある）。
            //    **扱える alg でなければ断る** — **ここで止めないと、
            //    発行の直前に既定（RS256）へ落ちて、登録の誤りが分からない。**
            string signingAlg = ClientRegistrationProvider.GetString(
                metadata, Const.ClientIdTokenSignedResponseAlg);

            if (!string.IsNullOrEmpty(signingAlg))
            {
                //  **鍵を設定していない alg も断る**（RSA の鍵は alg ごと。#571）。
                if (!SigningKeys.IsAvailable(signingAlg))
                {
                    description = string.Format(
                        "The id_token_signed_response_alg ({0}) is not supported.", signingAlg);
                    return false;
                }

                model.IdTokenSignedResponseAlg = signingAlg;
            }

            //  **`authorization_signed_response_alg`**（JARM §3。#370）。**id_token と同じく、扱える alg でなければ断る。**
            string jarmAlg = ClientRegistrationProvider.GetString(
                metadata, Const.ClientAuthorizationSignedResponseAlg);

            if (!string.IsNullOrEmpty(jarmAlg))
            {
                if (!SigningKeys.IsAvailable(jarmAlg))
                {
                    description = string.Format(
                        "The authorization_signed_response_alg ({0}) is not supported.", jarmAlg);
                    return false;
                }

                model.AuthorizationSignedResponseAlg = jarmAlg;
            }

            #endregion

            #region プロファイルの強制（#346 の段階 1）

            //  **RFC 9126 §6 / RFC 9101 §10.5 / RFC 9449 §5.2 / RFC 8705 §3.4 のクライアント メタデータ。**
            //    **値は JSON の真偽値**（どれも Boolean と定義されている）。
            //    **真偽値でなければ断る** — **`"true"` の文字列を黙って false にすると、
            //    締めたつもりで締まっていない登録ができる**（無視すると黙って弱くなるもの）。
            bool requirePar, requireSignedRequestObject, dpopBound, tlsCertBound;

            if (!ClientRegistrationProvider.GetFlag(metadata,
                    Const.ClientRequirePushedAuthorizationRequests, out requirePar, ref description)
                || !ClientRegistrationProvider.GetFlag(metadata,
                    Const.ClientRequireSignedRequestObject, out requireSignedRequestObject, ref description)
                || !ClientRegistrationProvider.GetFlag(metadata,
                    Const.ClientDPoPBoundAccessTokens, out dpopBound, ref description)
                || !ClientRegistrationProvider.GetFlag(metadata,
                    Const.ClientTlsClientCertificateBoundAccessTokens, out tlsCertBound, ref description))
            {
                return false;
            }

            model.RequirePar = requirePar;
            model.RequireSignedRequestObject = requireSignedRequestObject;
            model.DPoPBoundAccessTokens = dpopBound;
            model.TlsCertBoundAccessTokens = tlsCertBound;

            #endregion

            //  **登録種別は normal。** **FAPI の登録は、鍵や証明書の登録を要する。**
            model.ClientMode = OAuth2AndOIDCEnum.ClientMode.normal.ToStringByEmit();

            code = "";
            return true;
        }

        #endregion

        #region 補助

        #region metadataの読み書き

        /// <summary>そのメタデータが在るか（null でない値として）</summary>
        /// <param name="metadata">要求の JSON</param>
        /// <param name="name">名前</param>
        /// <returns>在れば true</returns>
        private static bool Has(JObject metadata, string name)
        {
            JToken token = metadata[name];

            return token != null && token.Type != JTokenType.Null;
        }

        /// <summary>真偽値のメタデータを読む（#346）</summary>
        /// <param name="metadata">要求の JSON</param>
        /// <param name="name">名前</param>
        /// <param name="value">値（無ければ false）</param>
        /// <param name="description">誤りの説明</param>
        /// <returns>**無いか、真偽値なら true**（真偽値でなければ false）</returns>
        private static bool GetFlag(JObject metadata, string name, out bool value, ref string description)
        {
            value = false;

            if (!ClientRegistrationProvider.Has(metadata, name))
            {
                return true;
            }

            if (metadata[name].Type != JTokenType.Boolean)
            {
                description = string.Format("The {0} must be a boolean.", name);
                return false;
            }

            value = (bool)metadata[name];
            return true;
        }

        /// <summary>文字列のメタデータを読む</summary>
        /// <param name="metadata">要求の JSON</param>
        /// <param name="name">名前</param>
        /// <returns>値（無ければ空）</returns>
        private static string GetString(JObject metadata, string name)
        {
            return ClientRegistrationProvider.Has(metadata, name)
                ? (metadata[name].Type == JTokenType.String
                    ? (string)metadata[name] : metadata[name].ToString())
                : "";
        }

        /// <summary>配列のメタデータを読む</summary>
        /// <param name="metadata">要求の JSON</param>
        /// <param name="name">名前</param>
        /// <returns>値の一覧（無ければ 0 件）</returns>
        /// <remarks>
        /// **配列でも、空白区切りの文字列でも受ける。**
        /// **仕様は配列**（RFC 7591 §2）だが、**この実装は列挙を空白区切りで持つ**ので、
        /// **どちらで来ても同じに扱える方が、取り違えが起きない。**
        /// **空の要素と重複は捨てる。**
        /// </remarks>
        private static List<string> GetStrings(JObject metadata, string name)
        {
            List<string> ret = new List<string>();

            if (!ClientRegistrationProvider.Has(metadata, name))
            {
                return ret;
            }

            JToken token = metadata[name];

            if (token.Type == JTokenType.Array)
            {
                foreach (JToken item in (JArray)token)
                {
                    string value = ((string)item ?? "").Trim();

                    if (!string.IsNullOrEmpty(value) && !ret.Contains(value))
                    {
                        ret.Add(value);
                    }
                }

                return ret;
            }

            return OAuth2AndOIDCSpec.ToDistinctList(ClientRegistrationProvider.GetString(metadata, name));
        }

        /// <summary>URI のメタデータを読んで入れる</summary>
        /// <param name="metadata">要求の JSON</param>
        /// <param name="name">名前</param>
        /// <param name="maxLength">上限</param>
        /// <param name="set">入れ先</param>
        /// <param name="description">誤りの説明</param>
        /// <returns>通してよいなら true</returns>
        /// <remarks>
        /// **http・https の絶対 URI でなければ断る**（表示用でも、相対の値は意味を持たない。#459）。
        /// RFC 7591 §2 は、これらを Web ページ・画像・文書・鍵の URL と定める。
        /// **以前は `IsWellFormedUriString` だけで、`javascript:`・`data:`・`file:` も受け**（使う箇所では絞っていた）、
        /// **符号化していない非 ASCII を、net48 版は断り net10.0 版は受けていた**（#459）。
        /// 項目ごとの、より厳しい確かめ（https・行き先のアドレスなど）は、呼び出し側に残す。
        /// </remarks>
        private static bool SetUri(JObject metadata, string name, int maxLength,
            Action<string> set, ref string description)
        {
            string value = ClientRegistrationProvider.GetString(metadata, name);

            if (string.IsNullOrEmpty(value))
            {
                return true;
            }

            if (maxLength < value.Length)
            {
                description = string.Format("The {0} is too long.", name);
                return false;
            }

            if (!ClientRegistrationProvider.IsHttpOrHttpsUri(value))
            {
                description = string.Format("The {0} must be an absolute http or https URI.", name);
                return false;
            }

            set(value);
            return true;
        }

        /// <summary>`jwks` を読んで、鍵の 2 列に入れる</summary>
        /// <param name="metadata">要求の JSON</param>
        /// <param name="model">保存する形（入出力）</param>
        /// <param name="description">誤りの説明（出力）</param>
        /// <returns>通してよいなら true</returns>
        /// <remarks>
        /// **列は「JWK 1 本を Base64URL にしたもの」が 2 本**
        /// （`JwkRsaPublickey` / `JwkECDsaPublickey`）。**JWK Set は持てない。**
        /// **`CmnEndpoints.ClientAuthentication` が、この 2 本を順に試す。**
        ///
        /// **断る形**（**どれも「黙って落とすと、後で認証に失敗する」もの**）。
        ///
        /// | | |
        /// |---|---|
        /// | `keys` が無い・空・配列でない | RFC 7517 §5 |
        /// | **同じ `kty` が 2 本以上** | **列が 1 本しか持てない。** 先頭を採ると、**もう一方の鍵で署名したときに失敗する** |
        /// | **`RSA` / `EC` 以外の `kty`** | **この実装が検証できない**（`JwtAssertion.Verify` が `kty` で RSA / EC を選ぶ） |
        /// | **`use` が `sig` でない** | **クライアント認証に使う鍵である**（暗号用を黙って受けない。RFC 7517 §4.2） |
        ///
        /// ※ クライアント認証に使う、クライアントの公開鍵（サーバの鍵・software_statement の発行者の鍵とは別）
        /// </remarks>
        private static bool ParseJwks(JObject metadata,
            ManageAddSaml2OAuth2DataViewModel model, out string description)
        {
            description = "";

            JToken jwks = metadata[Const.ClientJwks];

            if (jwks.Type != JTokenType.Object)
            {
                description = "The jwks must be a JSON object (RFC 7517 Section 5).";
                return false;
            }

            JToken keys = jwks[JwtConst.keys];

            if (keys == null || keys.Type != JTokenType.Array || !keys.Any())
            {
                description = "The jwks must have a non-empty keys array "
                    + "(RFC 7517 Section 5).";
                return false;
            }

            foreach (JToken key in keys)
            {
                if (key.Type != JTokenType.Object)
                {
                    description = "Each key in the jwks must be a JSON object.";
                    return false;
                }

                JObject jwk = (JObject)key;

                //  **署名の検証に使う鍵だけを受ける**（RFC 7517 §4.2。`use` は任意）。
                string use = (string)jwk[Const.JwkUse];

                if (!string.IsNullOrEmpty(use) && use != Const.JwkUseSig)
                {
                    description = "This deployment uses the jwks for client authentication, "
                        + "so each key must have use=sig (or no use).";
                    return false;
                }

                string kty = (string)jwk[JwtConst.kty];
                string encoded = JwtUtil.EncodeRegisteredJwk(jwk);

                if (kty == JwtConst.RSA)
                {
                    if (!string.IsNullOrEmpty(model.JwkRsaPublickey))
                    {
                        description = "This deployment stores one RSA key per client, "
                            + "so the jwks must not have two RSA keys.";
                        return false;
                    }

                    model.JwkRsaPublickey = encoded;
                }
                else if (kty == JwtConst.EC)
                {
                    if (!string.IsNullOrEmpty(model.JwkECDsaPublickey))
                    {
                        description = "This deployment stores one EC key per client, "
                            + "so the jwks must not have two EC keys.";
                        return false;
                    }

                    model.JwkECDsaPublickey = encoded;
                }
                else
                {
                    description = string.Format(
                        "The key type ({0}) is not supported by this deployment. "
                        + "Use RSA or EC.", kty);
                    return false;
                }
            }

            return true;
        }

        #endregion

        #region redirect_uri

        /// <summary>折り返し先として使える値か</summary>
        /// <param name="redirectUri">redirect_uri</param>
        /// <returns>使えるなら true</returns>
        /// <remarks>
        /// **絶対 URI で、フラグメントを持たないこと**（RFC 6749 §3.1.2）。
        /// **ワイルドカードは受けない**（#263 / #306 と同じ方針。照合は完全一致）。
        /// **長さは 1 本ぶんの上限まで**（`Const.MaxLengthOfUri`）。
        ///
        /// **読み方は、Open棟梁 の `UriOperator.TryCreateAbsoluteUri`**（OpenTouryo#728。#459）。
        /// #437 でここにまとめた読み方を、部品にしたもの（同じ読み方）：
        /// **ASCII の印字できる文字（`!`〜`~`）だけ**、**`IsWellFormedUriString` と `Uri.TryCreate` を重ね**、**`file` のスキームを断る**。
        /// **`Uri.TryCreate` だけでは、Unix で `/` で始まる値（相対パス）を `file` の絶対 URI にし**、
        /// **`IsWellFormedUriString` は、符号化していない非 ASCII を、.NET Framework では断り .NET では受ける**（#437）。
        /// **ネイティブ アプリのカスタム スキーム（RFC 8252）は通す**ので、スキームは指定しない。
        /// 日本語などは `%E6%97%A5` のように符号化して登録する（照合は完全一致なので、符号化した形に揃っている方が確実）。
        /// </remarks>
        private static bool IsValidRedirectUri(string redirectUri)
        {
            if (string.IsNullOrEmpty(redirectUri)
                || Const.MaxLengthOfUri < redirectUri.Length
                || redirectUri.Contains("*")
                || !UriOperator.TryCreateAbsoluteUri(redirectUri, out Uri uri))
            {
                return false;
            }

            //  **フラグメントは禁止**（RFC 6749 §3.1.2）。
            return string.IsNullOrEmpty(uri.Fragment);
        }

        /// <summary>http・https の絶対 URI か（#459）</summary>
        /// <param name="value">URI</param>
        /// <returns>そうなら true</returns>
        /// <remarks>読み方は `IsValidRedirectUri` と同じ（`UriOperator.TryCreateAbsoluteUri`）で、スキームを http・https に限る。</remarks>
        private static bool IsHttpOrHttpsUri(string value)
        {
            return UriOperator.TryCreateAbsoluteUri(value, out Uri _, Uri.UriSchemeHttp, Uri.UriSchemeHttps);
        }

        /// <summary>フラグメント（`#…`）を持つか（#426）</summary>
        /// <param name="value">絶対 URI（`SetUri` で確かめた値）</param>
        /// <returns>持てば true（**空の `#` も持つと数える**。読めなければ true）</returns>
        private static bool HasFragment(string value)
        {
            return value.IndexOf('#') >= 0
                || !Uri.TryCreate(value, UriKind.Absolute, out Uri uri)
                || !string.IsNullOrEmpty(uri.Fragment);
        }

        /// <summary>スキーム・ホスト・ポートが同じか（Front-Channel Logout 1.0 §2。#426）</summary>
        /// <param name="a">URI</param>
        /// <param name="b">URI</param>
        /// <returns>どちらも絶対 URI で、スキーム・ホスト・ポートが同じなら true（**ホストは大文字小文字を区別しない**）</returns>
        private static bool IsSameOrigin(string a, string b)
        {
            return Uri.TryCreate(a, UriKind.Absolute, out Uri x)
                && Uri.TryCreate(b, UriKind.Absolute, out Uri y)
                && string.Equals(x.Scheme, y.Scheme, StringComparison.OrdinalIgnoreCase)
                && string.Equals(x.Host, y.Host, StringComparison.OrdinalIgnoreCase)
                && x.Port == y.Port;
        }

        #endregion

        #region response_type

        /// <summary>response_type の要素に分ける</summary>
        /// <param name="responseType">response_type（空白か「+」で区切られている）</param>
        /// <returns>要素の並び</returns>
        /// <remarks>
        /// **列には `+` で繋いで入れる**（空白は区切りと区別が付かない）。
        /// **要求の JSON では空白で来る**（`code id_token`）。**どちらでも読めるようにする。**
        /// </remarks>
        private static string[] Elements(string responseType)
        {
            return (responseType ?? "").ToLower().Split(
                new char[] { ' ', '+' }, StringSplitOptions.RemoveEmptyEntries);
        }

        /// <summary>2 つの response_type が、同じ組み合わせか</summary>
        /// <param name="a">response_type</param>
        /// <param name="b">response_type</param>
        /// <returns>同じなら true</returns>
        /// <remarks>
        /// **要素の集合として比べる**
        /// （OAuth 2.0 Multiple Response Types §4 : 順序は意味を持たない）。
        /// </remarks>
        private static bool IsSameTypeSet(string a, string b)
        {
            string[] x = ClientRegistrationProvider.Elements(a);
            string[] y = ClientRegistrationProvider.Elements(b);

            return x.Length == y.Length && x.All(t => y.Contains(t));
        }

        #endregion

        #endregion
    }
}
