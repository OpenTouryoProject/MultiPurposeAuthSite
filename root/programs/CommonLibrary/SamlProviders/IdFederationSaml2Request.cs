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
//* クラス名        ：IdFederationSaml2Request
//* クラス日本語名  ：ID 連携（SAML2）の AuthnRequest を、上流ごとの鍵で作る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/14  玄人 幸道         新規（#292 の段階 4-a。Open棟梁 #606 の追随）
//*  2026/11/14  玄人 幸道         送り先（上流の SSO の口）を Destination に入れる版の SAML2Client.CreateRedirectRequest にした（SAML Bindings §3.4.5.2。OpenTouryo#693。#391）
//*  2026/11/17  玄人 幸道         要求の Issuer（この SP の entityID）を IssuerOf にまとめた（応答の Audience と照合する。#389）
//*  2026/11/30  玄人 幸道         要求の ProtocolBinding（応答の受け取り方）を HTTP-POST にした（SAML Profiles §4.1.2 の手順 5 は、応答の HTTP-Redirect を禁じる。#445）
//*  2026/12/15  玄人 幸道         上流に再認証を求める要求（ForceAuthn="true"）を、部品を組んで作れるようにした（SAML Core 3.4.1。#563）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;

using System.Security.Cryptography;
using System.Xml;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Security;

namespace MultiPurposeAuthSite.SamlProviders
{
    /// <summary>
    /// ID 連携（SAML2）の `AuthnRequest` を、**上流ごとの鍵で**作る（#292 の段階 4-a）。
    /// </summary>
    /// <remarks>
    /// **(2)（下流 → 上流の要求）の署名鍵を、相手ごとに替えられるようにしたもの**である。
    ///
    /// | | 鍵 |
    /// |---|---|
    /// | **行に `signing_pfx_file_path` が在る** | **その `.pfx`**（相手ごと） |
    /// | 空 | **共通設定**（`SpRp_RsaPfxFilePath`。**従来どおり**） |
    ///
    /// **Open棟梁 [#606](https://github.com/OpenTouryoProject/OpenTouryo/issues/606) で、
    /// `SAML2Client.CreateRedirectRequest` に鍵を渡せるようになった。**
    /// **それまでは、Open棟梁 が設定から 1 本だけ読んでいた**ので、相手ごとに分けられなかった。
    ///
    /// **両アプリの `AccountController` に同文で置かない**ため、`CommonLibrary` に在る
    /// （`IdFederationSaml2Metadata` と同じ理由）。
    /// </remarks>
    public static class IdFederationSaml2Request
    {
        /// <summary>
        /// その上流へ送る `AuthnRequest`（Redirect Binding）のクエリ文字列を作る。
        /// </summary>
        /// <param name="upstream">上流の登録</param>
        /// <param name="destination">送り先（上流の SSO の口。メタデータ → 設定の順で決めたもの。#391）</param>
        /// <param name="relayState">RelayState（送った state）</param>
        /// <param name="id">out 作った要求の ID（応答の `InResponseTo` と照合する）</param>
        /// <param name="forceAuthn">上流に再認証を求めるなら true（`ForceAuthn="true"`。SAML Core 3.4.1。#563）</param>
        /// <returns>クエリ文字列（`SAMLRequest` ＋ `SigAlg` ＋ `Signature`）</returns>
        /// <remarks>
        /// **`Issuer` は `http://` ＋ 上流に登録された `client_id`**
        /// （**上流はこれで SP の登録を引く**。`CmnEndpoints.VerifySamlRequest`）。
        ///
        /// **ACS URL は入れない**（**上流が登録値（`redirect_uri_saml`）から解決する**。#276）。
        ///
        /// **`NameIDFormat` は `EmailAddress`**（#286 の決め事）。
        ///
        /// **`ProtocolBinding`（応答の受け取り方）は HTTP-POST**（#445）。**要求そのものは Redirect Binding で送る。**
        /// **SAML Profiles §4.1.2 の手順 5 は、`<Response>` に HTTP-Redirect を使うことを禁じる**ので、禁じられた形を求めない。
        /// **以前は HTTP-Redirect を求めていた。** 受け口（`AccountController.IdFederation` の ACS）は、GET と POST の両方を受ける。
        ///
        /// **`Destination` に送り先を入れる**（#391）。**署名した要求には `Destination` が要る**
        /// （SAML Bindings §3.4.5.2）。**以前は入れていなかった**（Open棟梁 の従来の版。OpenTouryo#693 で `[Obsolete]` になった）。
        /// **送り先が空なら作らない**（Open棟梁 の版も空を受けない。呼び出し側は、空なら送らずにエラー画面にしている）。
        /// </remarks>
        public static string CreateRedirectRequest(
            IdFederationUpstream upstream, string destination, string relayState, out string id, bool forceAuthn = false)
        {
            id = "";

            if (upstream == null || string.IsNullOrEmpty(destination))
            {
                return "";
            }

            // **上流に登録された client_id**（OIDC の ID 連携と同じものを使う）。
            string issuer = IdFederationSaml2Request.IssuerOf(upstream);

            DigitalSign digitalSign = IdFederationSaml2Request.SigningKeyOf(upstream);

            if (forceAuthn)
            {
                //  **再認証を求める要求は、部品を組んで作る**（#563。人の判断）。
                //    **Open棟梁 の `SAML2Client.CreateRedirectRequest` に `ForceAuthn` の引数が無い**ので、
                //    **同じ中身（`SAML2Bindings.CreateRequest` → `EncodeAndSignRedirect`）を組み、間で属性を足す。**
                //    **鍵は、上流の鍵が無ければ共通設定**（`CreateRedirectRequest` の鍵を渡さない版と同じ）。
                //    **Open棟梁 に引数が入ったら、そちらの版に移す**（組み方を二重に持つと、部品の側の変更（属性・`Destination` の入れ方）に、この経路だけが取り残される）。
                XmlDocument request = SAML2Bindings.CreateRequest(
                    issuer, SAML2Enum.ProtocolBinding.HttpPost, SAML2Enum.NameIDFormat.EmailAddress,
                    "", destination, out id);

                request.DocumentElement.SetAttribute("ForceAuthn", "true");

                DigitalSign forceAuthnSign = digitalSign ?? new DigitalSignX509(
                    CmnClientParams.RsaPfxFilePath, CmnClientParams.RsaPfxPassword, HashAlgorithmName.SHA256);

                return SAML2Bindings.EncodeAndSignRedirect(
                    SAML2Enum.RequestOrResponse.Request, request.OuterXml, relayState, forceAuthnSign);
            }

            if (digitalSign == null)
            {
                //  **鍵を渡さない**（**Open棟梁 が共通設定から読む**。従来どおり）。
                return SAML2Client.CreateRedirectRequest(
                    SAML2Enum.RequestOrResponse.Request,
                    SAML2Enum.ProtocolBinding.HttpPost,
                    SAML2Enum.NameIDFormat.EmailAddress,
                    issuer, "", destination, relayState, out id);
            }

            //  **この上流用の鍵で署名する**（Open棟梁 #606 の口）。
            return SAML2Client.CreateRedirectRequest(
                SAML2Enum.RequestOrResponse.Request,
                SAML2Enum.ProtocolBinding.HttpPost,
                SAML2Enum.NameIDFormat.EmailAddress,
                issuer, "", destination, relayState, digitalSign, out id);
        }

        /// <summary>この SP（汎用認証サイト）の、上流に対する entityID（要求の Issuer）</summary>
        /// <param name="upstream">上流の登録</param>
        /// <returns>entityID（"http://" ＋ 上流に登録された client_id）</returns>
        /// <remarks>
        /// **要求の Issuer に入れ、応答の Audience と照合する**（SAML Profiles §4.1.4.2。#389）。
        /// **同じ値を 1 か所で作る**（送る値と照合する値がずれないように）。
        /// </remarks>
        public static string IssuerOf(IdFederationUpstream upstream)
        {
            return "http://" + upstream.ClientId;
        }

        /// <summary>その上流用の署名鍵（無ければ null）</summary>
        /// <param name="upstream">上流の登録</param>
        /// <returns>DigitalSign（無ければ null ＝ 共通設定に倒す）</returns>
        /// <remarks>
        /// **読めなければ null を返す**（**共通設定に倒れる**）。**理由はログに残す**（#253）。
        /// **ここで落とさない** — **鍵の設定を間違えただけで、連携の口が死ぬのを避ける。**
        /// </remarks>
        private static DigitalSign SigningKeyOf(IdFederationUpstream upstream)
        {
            if (upstream == null || string.IsNullOrEmpty(upstream.SigningPfxFilePath))
            {
                return null;
            }

            try
            {
                //  **パスワードは、行に在ればそれ。無ければ共通設定**
                //    （**同じ `.pfx` のパスワードを 2 か所に書かせない**）。
                string password = string.IsNullOrEmpty(upstream.SigningPfxPassword)
                    ? CmnClientParams.RsaPfxPassword : upstream.SigningPfxPassword;

                return new DigitalSignX509(
                    upstream.SigningPfxFilePath, password, HashAlgorithmName.SHA256);
            }
            catch (System.Exception ex)
            {
                Logging.MyOperationTrace(string.Format(
                    "The signing key for an ID federation upstream could not be read. "
                        + "(key: {0}, {1})", upstream.Key, ex.GetType().Name));

                return null;
            }
        }
    }
}
