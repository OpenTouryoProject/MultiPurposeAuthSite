//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：AcsUrlListAttribute
//* クラス日本語名  ：ACS URL（redirect_uri_saml）の入力の確かめ（#625）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/29  玄人 幸道         新規（#625）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

using System;
using System.ComponentModel.DataAnnotations;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;

namespace MultiPurposeAuthSite.ViewModels
{
    /// <summary>ACS URL（`redirect_uri_saml`）の入力の確かめ（#625）</summary>
    /// <remarks>
    /// **空白で区切った値の 1 つ 1 つが、http・https の絶対 URI か、記号の `test_self_saml`（自己テストの受け口）であること**を確かめる。
    /// **IdP の役は、ACS URL を `<form action>` に出して自動で送る**（`PostBinding.cshtml`）ので、
    /// **`javascript:` などの擬似スキームを登録させると、送ったところで IdP のオリジンのスクリプトとして動く**。
    /// **SAML の ACS URL に、ほかのスキームを使う理由は無いとみている**（応答は HTTP-POST Binding だけで返す。#445）。**スキームを絞るのは、仕様の求めではなく、MPAS の設計の判断**である（OIDC の form_post の #433 と同じ）。
    /// **空は通す**（ACS URL は任意の項目。長さは `StringLength` が見る）。
    /// **画面を通らない登録（設定ファイルのクライアントなど）は、応答を返すときに `CmnEndpoints.CreateSamlResponse` が見る。**
    /// </remarks>
    [AttributeUsage(AttributeTargets.Property)]
    public sealed class AcsUrlListAttribute : ValidationAttribute
    {
        /// <summary>値を確かめる</summary>
        /// <param name="value">入力の値</param>
        /// <returns>通してよければ true</returns>
        public override bool IsValid(object value)
        {
            return AcsUrlListAttribute.IsAcceptable(value as string);
        }

        /// <summary>空白で区切った ACS URL の列を、通してよいか</summary>
        /// <param name="list">ACS URL の列（空白区切り）</param>
        /// <returns>空か、すべての値が http・https の絶対 URI か `test_self_saml` なら true</returns>
        public static bool IsAcceptable(string list)
        {
            if (string.IsNullOrWhiteSpace(list))
            {
                return true;
            }

            foreach (string url in OAuth2AndOIDCSpec.SplitSpaceDelimited(list))
            {
                //  **記号は、応答のときと同じ比べ方**（`ToLower` で一致。`CmnEndpoints.CreateSamlResponse`）
                if (url.ToLower() == Const.TestSelfSaml)
                {
                    continue;
                }

                //  **読み方は Open棟梁 の `UriOperator.TryCreateAbsoluteUri`**（OS・版によらない。#459）
                if (!UriOperator.TryCreateAbsoluteUri(url, out Uri _, Uri.UriSchemeHttp, Uri.UriSchemeHttps))
                {
                    return false;
                }
            }

            return true;
        }
    }
}
