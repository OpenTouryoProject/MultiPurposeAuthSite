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
//* クラス名        ：PPIDExtension
//* クラス日本語名  ：PPIDExtension（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2020/01/07  西野 大介         新規
//*  2026/09/30  玄人 幸道         PPID を OP だけが戻せる形にした（#140 の段階 2）
//*  2026/09/30  玄人 幸道         発行した sub を対応表から引き、無ければ記録するようにした（#151 の段階 2）
//*  2026/10/12  玄人 幸道         SAML2 の属性で使う利用者を返すオーバーロードを足した（#286 の段階 4）
//*  2026/10/31  玄人 幸道         Util から Util/Sts へ移した（配置の見直し。#294）
//*  2026/11/12  玄人 幸道         sector_identifier_uri が在れば、そのホストを pairwise の Sector にした（OIDC Core 1.0 §8.1。#364）
//*  2026/12/03  玄人 幸道         Sector のホストを、ほかの箇所と違い Uri.TryCreate のまま読む理由を書いた（保存済みの値で sub を変えないため。#459）
//*  2026/12/29  玄人 幸道         .NET のコード分析のセキュリティの規則の警告を、理由を書いて抑えた（#602）
//*  2027/01/01  玄人 幸道         PPID を HMAC-SHA256 で作り、表（SubjectIdProvider）でだけ引くようにした（AES-CBC の復号の経路を消した。SAML2 の persistent の NameID も表に記録する。#646）
//**********************************************************************************

#if NETFX
using MultiPurposeAuthSite.Entity;
#else
//
#endif

using System;
using System.Security.Cryptography;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Extensions.Sts;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;
using Touryo.Infrastructure.Public.Security;
using Touryo.Infrastructure.Public.FastReflection;
using MultiPurposeAuthSite.Util;

namespace MultiPurposeAuthSite.Util.Sts
{
    /// <summary>PPIDExtension</summary>
    public static class PPIDExtension
    {
        #region public

        #region GetSubForXXXX
        /// <summary>
        /// userNameから、設定に従ってsubを取得する。
        /// </summary>
        /// <param name="iss">string</param>
        /// <param name="userName">string</param>
        /// <param name="nameIDFormat">SAML2Enum.NameIDFormat</param>
        /// <returns>sub</returns>
        public static string GetSubForSAML2(string iss, string userName, SAML2Enum.NameIDFormat nameIDFormat)
        {
            ApplicationUser user = null;
            return PPIDExtension.GetSubForSAML2(iss, userName, nameIDFormat, out user);
        }

        /// <summary>
        /// userNameから、設定に従ってsubを取得する（利用者も返す）。
        /// </summary>
        /// <param name="iss">string</param>
        /// <param name="userName">string</param>
        /// <param name="nameIDFormat">SAML2Enum.NameIDFormat</param>
        /// <param name="user">ApplicationUser（引けなければ null）</param>
        /// <returns>sub</returns>
        /// <remarks>
        /// **アサーションの `AttributeStatement` に利用者の値を入れる**ため（#286 の段階 4）。
        /// **ここで既に利用者を引いている**ので、**呼び出し側が引き直さずに済む**ようにした。
        /// </remarks>
        public static string GetSubForSAML2(
            string iss, string userName, SAML2Enum.NameIDFormat nameIDFormat,
            out ApplicationUser user)
        {
            string sub = PPIDExtension.GetSubForOIDC(iss, userName, out user);

            switch (nameIDFormat)
            {
                case SAML2Enum.NameIDFormat.Unspecified:
                    //sub = sub;
                    break;
                case SAML2Enum.NameIDFormat.EmailAddress:
                    sub = user.Email;
                    break;
                case SAML2Enum.NameIDFormat.Persistent:
                    //  **表に記録し、記録した値を出す**（#646。OIDC の pairwise の sub と同じ作り）。
                    //    **Sector は `saml:` の接頭辞で OIDC と分ける**（`SamlSectorOf`）。
                    sub = PPIDExtension.RecordedPPID(PPIDExtension.SamlSectorOf(iss), user.Id);
                    break;
                //case SAML2Enum.NameIDFormat.Transient:
                //    sub = "????";
                //    break;
            }

            return sub;
        }

        /// <summary>
        /// userNameから、設定に従ってsubを取得する。
        /// </summary>
        /// <param name="clientId">string</param>
        /// <param name="userName">string</param>
        /// <param name="user">ApplicationUser</param>
        /// <returns>sub</returns>
        public static string GetSubForOIDC(string clientId, string userName, out ApplicationUser user)
        {
            string sub = "";
            user = null;

            if (string.IsNullOrEmpty(userName))
            {
                // Client認証
                sub = Helper.GetInstance().GetClientName(clientId);
            }
            else
            {
                user = CmnUserStore.FindByName(userName);

                if (user == null)
                {
                    // Client認証
                    sub = userName;
                }
                else
                {
                    // Resource Owner認証
                    string subjectTypes = Helper.GetInstance().GetSubjectTypes(clientId);

                    // **pairwise だけが別**（それ以外は public。既定も public）。
                    if (subjectTypes == OAuth2AndOIDCEnum.SubjectTypes.pairwise.ToStringByEmit())
                    {
                        //  **PPID も Sector で作る**（#364）。**同じ Sector のクライアントは、同じ sub になる**（OIDC Core 1.0 §8.1）。
                        //  **PPID は戻せない**（#646）ので、**表に記録できなければ出さない**（`RecordedPPID`。受けた sub から利用者を引けなくなる）。
                        sub = PPIDExtension.RecordedPPID(PPIDExtension.GetSector(clientId, subjectTypes), user.Id); // PPID
                    }
                    else
                    {
                        // **発行した sub を記録し、2 回目以降はそこから返す**（#151 の段階 2）。
                        //   **計算し直さない**ので、`subject_types` の既定や PPID の作り方を変えても、
                        //   **発行済みの sub は動かない**（RP は sub を主キーとして保存している）。
                        //   **pairwise 専用ではなく、public も入れる。**
                        //   そうしないと、既定値の変更を無害にできない。
                        //   **public の sub（利用者 ID）は表に無くても引ける**ので、記録できなくても出す（従来どおり）。
                        sub = SubjectIdProvider.GetOrAdd(
                            PPIDExtension.GetSector(clientId, subjectTypes), user.Id, user.Id);
                    }
                }
            }
            return sub;
        }
        #endregion

        #region GetUserFromSub
        /// <summary>
        /// 設定に従ったsubから、ApplicationUserを取得する。
        /// </summary>
        /// <param name="clientId">string</param>
        /// <param name="sub">string</param>
        /// <returns>ApplicationUser</returns>
        public static ApplicationUser GetUserFromSub(string clientId, string sub)
        {
            string subjectTypes = "";
            return PPIDExtension.GetUserFromSub(clientId, sub, out subjectTypes);
        }

        /// <summary>
        /// 設定に従ったsubから、ApplicationUserを取得する。
        /// </summary>
        /// <param name="clientId">string</param>
        /// <param name="sub">string</param>
        /// <param name="subjectTypes">string</param>
        /// <returns>ApplicationUser</returns>
        public static ApplicationUser GetUserFromSub(string clientId, string sub, out string subjectTypes)
        {
            ApplicationUser user = null;

            subjectTypes = Helper.GetInstance().GetSubjectTypes(clientId);

            // **まず対応表を引く**（#151 の段階 2）。
            //   **発行したときに記録してある**ので、**いまの subject_types の設定に関わらず引ける。**
            //   設定を変えた後でも、**以前の sub を持つ RP が壊れない**のはここが効くため。
            string recordedUserId = SubjectIdProvider.GetUserId(
                PPIDExtension.GetSector(clientId, subjectTypes), sub);

            if (!string.IsNullOrEmpty(recordedUserId))
            {
                user = CmnUserStore.FindById(recordedUserId);

                if (user != null)
                {
                    return user;
                }
            }

            // **表に無い場合は、subject_types で引く。**
            //   表を入れる前に発行した sub、または利用者が削除された場合。
            // **pairwise だけが別**（それ以外は public。既定も public）。
            if (subjectTypes == OAuth2AndOIDCEnum.SubjectTypes.pairwise.ToStringByEmit())
            {
                // **pairwise の sub は、表でしか引かない**（#646）。
                //   **#140 の段階 2 から #646 までは、表に無い PPID を AES-CBC で復号して引いていた**（MAC が無く、書き換えた値を確かめずに復号していた）。
                //   **PPID は発行のときに必ず表に記録する**ので、表に無い pairwise の sub は、この OP が出したものではないか、利用者が削除されている。
                user = null;
            }
            else
            {
                user = CmnUserStore.FindById(sub);
            }

            return user;
        }
        #endregion

        /// <summary>GetUserFromSubのヌルポ対策で実装</summary>
        /// <param name="clientId">string</param>
        /// <param name="sub">string</param>
        /// <returns>userName</returns>
        /// <remarks>
        /// **pairwise でも利用者名を返せるようになった**（#140 の段階 2）。
        /// 以前は復元できなかったため `"PPID: " + sub` を返しており、
        /// **オペレーション ログが PPID のままで読めず**、
        /// **`id_token_hint` から利用者を引く経路（#232）も成立していなかった。**
        ///
        /// **引けない場合は、従来どおり `"PPID: " + sub` を返す**
        /// （表に無い値：他のクライアント向けの値や、削除済みの利用者。#646 からは表でだけ引く）。
        /// </remarks>
        public static string GetUserNameFromSub(string clientId, string sub)
        {
            string subjectTypes = "";
            ApplicationUser user = PPIDExtension.GetUserFromSub(clientId, sub, out subjectTypes);

            if (user != null)
            {
                return user.UserName;        // Resource Owner認証
            }

            if (subjectTypes == OAuth2AndOIDCEnum.SubjectTypes.pairwise.ToStringByEmit())
            {
                return "PPID: " + sub;       // 復元できなかった PPID
            }

            return "";                       // Client認証
        }

        #endregion

        #region private

        /// <summary>client_id から Sector Identifier を決める（#151 の段階 2・#364）</summary>
        /// <param name="clientId">client_id</param>
        /// <param name="subjectTypes">登録の subject_types（呼び出し側が引いた値）</param>
        /// <returns>Sector Identifier</returns>
        /// <remarks>
        /// **pairwise の登録で、`sector_identifier_uri` が在れば、そのホスト**（OIDC Core 1.0 §8.1。#364）。
        /// **public の登録では、`sector_identifier_uri` が在っても `client_id`**（登録を引かない）。
        /// **対応表は (Sector, UserId) で、先に記録された `sub` を返す**ので、同じホストを Sector にする
        /// public と pairwise のクライアントが混ざると、**pairwise のクライアントに利用者 ID がそのまま出る**（逆も）。
        /// **Sector をホストで揃えるのは pairwise の機能**なので、pairwise に限る。
        /// **同じ `sector_identifier_uri` のホストで登録したクライアント同士は、同じ `sub` になる。**
        /// **値は、登録の口で取りに行き、中身に `redirect_uris` がすべて在ることを確かめてある**（OIDC Registration 1.0 §5）
        /// ので、**別の RP のホストを名乗って、その RP と同じ `sub` を得ることはできない。**
        ///
        /// **無ければ `client_id`**（以前どおり）。
        /// **§8.1 は「無ければ `redirect_uri` のホスト」とするが、そうしていない** —
        /// **そうすると、既存の pairwise のクライアントの `sub` が変わる**ため（RP は `sub` を主キーとして保存している）。
        /// **`redirect_uris` に複数のホストが在っても、`sector_identifier_uri` を求めない**のも、Sector が `client_id` だからである。
        ///
        /// 対応表（`SubjectIdentifier`）の列は **`Sector`**（意味）で持っているので、
        /// **既存行はそのまま有効**である（発行済みの `sub` は動かない）。
        /// **Sector が変わると（`sector_identifier_uri` のホストを変える・省く、`subject_type` を変える）、そのクライアントの `sub` は変わり、**
        /// **以前の Sector で発行した `sub` は引けなくなる**（対応表も PPID の復号も、いまの Sector で引くため）。
        /// </remarks>
        private static string GetSector(string clientId, string subjectTypes)
        {
            if (subjectTypes != OAuth2AndOIDCEnum.SubjectTypes.pairwise.ToStringByEmit())
            {
                return clientId ?? "";
            }

            string sectorIdentifierUri = Helper.GetInstance().GetClientSectorIdentifierUri(clientId);

            Uri uri;

            //  **ホスト名が Sector の列に入らない長さなら使わない**（構成ファイルの値は、登録の口の検査を通らないため）。
            //  **ここだけは、Open棟梁 の UriOperator.TryCreateAbsoluteUri（OpenTouryo#728）に寄せず、Uri.TryCreate のまま読む**（#459）。
            //    部品は、符号化していない非 ASCII を含む URL を読めないとする。2026/12 までの net10.0 版の動的登録はそうした値を受けていたので、
            //    部品で読むと、保存済みのクライアントの Sector が clientId に変わり、利用者の pairwise の sub が黙って変わる。
            //    登録の口は #459 で http・https の ASCII の絶対 URI に限ったので、これから入る値は、どちらで読んでも同じホストになる。
            if (!string.IsNullOrEmpty(sectorIdentifierUri)
                && Uri.TryCreate(sectorIdentifierUri, UriKind.Absolute, out uri)
                && !string.IsNullOrEmpty(uri.Host)
                && uri.Host.Length <= Const.MaxLengthOfSectorHost)
            {
                //  **ホスト名だけ**（§8.1 : "the host component of that URL"）。`Uri.Host` は小文字にそろう。
                //  **接頭辞を付けて、`client_id` の Sector と名前を分ける**（`Const.SectorHostPrefix`）。
                return Const.SectorHostPrefix + uri.Host;
            }

            return clientId ?? "";
        }

        /// <summary>
        /// Sector と UserID から、PPID（Pairwise Pseudonymous Identifier）を作る（#646）。
        /// </summary>
        /// <param name="sector">Sector（`GetSector` か `SamlSectorOf`）</param>
        /// <param name="userId">string</param>
        /// <returns>PPID（base64url の 43 文字）</returns>
        /// <remarks>
        /// **HMAC-SHA256（秘密 `SaltParameter` から導いた鍵、Sector ＋ 0x00 ＋ UserID）。戻せない**（#646）。
        ///
        /// **利用者は、対応表（`SubjectIdProvider`）でしか引かない。** 発行したときに必ず記録し（記録できなければ出さない）、
        /// 受けた sub は表で引く（`GetUserFromSub`）。
        ///
        /// **#140 の段階 2 から #646 までは、OP だけが戻せる暗号化（AES-CBC）だった。**
        /// **表に無い sub を復号して引く予備の経路**があり、**MAC が無いので、書き換えた値を確かめずに復号していた**
        /// （OWASP ASVS 5.0.0 11.3.3）。**表が #151 の段階 2 で入った後は、復号は予備でしかなかった**ので、表に寄せて、復号の経路を消した（人の判断）。
        ///
        /// - **決定的である**（同じ Sector・同じ利用者なら同じ値。表を失っても、次に発行するときに同じ値を記録し直せる）
        /// - **Sector ごとに変わる**（pairwise の目的）
        /// - **表に記録済みの sub は変わらない**（`GetOrAddRecorded` は記録した値を返す）。AES の PPID も、記録したものはそのまま使われる
        /// - **秘密（`SaltParameter`）を替えても、記録済みの sub は変わらない**（表が返す）
        /// - **表に無い AES の PPID は、次に発行するときに HMAC の値に 1 度だけ変わる**（#646 の別モデルのレビュー）。
        ///   **表（#151 の段階 2）より前に発行したもの**と、**`mem` のストアで起こし直して表が消えたもの**が当たる
        ///   （AES の PPID も表も develop にだけ在った）。**HMAC の値は決定的**なので、その後に表を失っても、同じ値を記録し直す
        /// </remarks>
        private static string GeneratePPID(string sector, string userId)
        {
            byte[] secret = CustomEncode.StringToByte(Config.SaltParameter ?? "", CustomEncode.UTF_8);
            byte[] key = PPIDExtension.Derive(secret, "ppid-hmac-key", new byte[0], 32);

            byte[] sectorBytes = CustomEncode.StringToByte(sector ?? "", CustomEncode.UTF_8);
            byte[] userIdBytes = CustomEncode.StringToByte(userId ?? "", CustomEncode.UTF_8);
            byte[] message = new byte[sectorBytes.Length + 1 + userIdBytes.Length];

            //  **Sector と UserID の間に 0x00 を置く**（つなぎ目をずらした別の組と、同じ入力にしない）。
            Buffer.BlockCopy(sectorBytes, 0, message, 0, sectorBytes.Length);
            Buffer.BlockCopy(userIdBytes, 0, message, sectorBytes.Length + 1, userIdBytes.Length);

            using (HMACSHA256 hmac = new HMACSHA256(key))
            {
                return CustomEncode.ToBase64UrlString(hmac.ComputeHash(message));
            }
        }

        /// <summary>
        /// 表でしか利用者を引けない sub を作り、記録する（#646）。
        /// </summary>
        /// <param name="sector">Sector</param>
        /// <param name="userId">UserId</param>
        /// <returns>記録した sub</returns>
        /// <remarks>
        /// **記録できなければ、出さずに断る**（例外）。**記録できなかった sub を出すと、受けた RP・SP から利用者を引けない。**
        /// </remarks>
        private static string RecordedPPID(string sector, string userId)
        {
            string sub = SubjectIdProvider.GetOrAddRecorded(
                sector, userId, PPIDExtension.GeneratePPID(sector, userId));

            if (string.IsNullOrEmpty(sub))
            {
                throw new InvalidOperationException("The pairwise subject identifier could not be recorded.");
            }

            return sub;
        }

        /// <summary>SAML2 の persistent の NameID の Sector（#646）</summary>
        /// <param name="iss">SP の Issuer（entityID）</param>
        /// <returns>Sector（`saml:` ＋ base64url(SHA-256(iss))）</returns>
        /// <remarks>
        /// **接頭辞（`Const.SectorSamlPrefix`）で、OIDC の Sector（`client_id`・`host:`）と名前を分ける**（分けないと、
        /// 同じ登録が OIDC と SAML2 を兼ねるとき、OIDC の sub（public なら利用者 ID そのもの）が NameID として出る）。
        /// **Issuer はハッシュにする**（長さが決まる。Sector の列は 256 文字で、`client_id` も 256 文字まで入る）。
        /// </remarks>
        private static string SamlSectorOf(string iss)
        {
            return Const.SectorSamlPrefix + CustomEncode.ToBase64UrlString(
                GetHash.GetHashBytes(CustomEncode.StringToByte(iss ?? "", CustomEncode.UTF_8), EnumHashAlgorithm.SHA256));
        }

        /// <summary>秘密・用途・sector から、鍵材料を導出する。</summary>
        /// <param name="secret">秘密（SaltParameter）</param>
        /// <param name="label">用途</param>
        /// <param name="sector">sector identifier（使わないなら空）</param>
        /// <param name="length">必要なバイト数（32 以下）</param>
        /// <returns>鍵材料</returns>
        private static byte[] Derive(byte[] secret, string label, byte[] sector, int length)
        {
            byte[] labelBytes = CustomEncode.StringToByte(label, CustomEncode.UTF_8);
            byte[] source = new byte[secret.Length + labelBytes.Length + sector.Length];

            Buffer.BlockCopy(secret, 0, source, 0, secret.Length);
            Buffer.BlockCopy(labelBytes, 0, source, secret.Length, labelBytes.Length);
            Buffer.BlockCopy(sector, 0, source, secret.Length + labelBytes.Length, sector.Length);

            byte[] hash = GetHash.GetHashBytes(source, EnumHashAlgorithm.SHA256);  // 32 バイト
            byte[] material = new byte[length];

            Buffer.BlockCopy(hash, 0, material, 0, length);

            return material;
        }

        #endregion
    }
}