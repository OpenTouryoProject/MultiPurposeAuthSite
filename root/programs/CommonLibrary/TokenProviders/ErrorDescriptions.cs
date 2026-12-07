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
//* クラス名        ：ErrorDescriptions
//* クラス日本語名  ：エラー応答の error_description の文面（地域化しない）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/06  玄人 幸道         新規（error_description を要求の言語で地域化しない。RFC 6749 §5.2。#474）
//**********************************************************************************

using System.Collections;
using System.Globalization;
using System.Resources;

using AppResources = MultiPurposeAuthSite.Resources.ApplicationOAuthBearerTokenProvider;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>
    /// **エラー応答の `error_description` の文面**（`ApplicationOAuthBearerTokenProvider` のリソース）を、**地域化せずに**引く（#474）。
    /// </summary>
    /// <remarks>
    /// **`error_description` は %x20-21 / %x23-5B / %x5D-7E の文字だけ**（RFC 6749 §5.2 の MUST NOT）。
    /// **以前はリソースを要求の言語（`Accept-Language: ja-JP`）で引いていたので、日本語になっていた。**
    /// **既定の（英語の）リソースは、どれもこの文字の範囲に収まる。**
    ///
    /// **利用者に見せるエラー画面では、今までどおり要求の言語で出す**（`ForScreen`。#474 で決めた）。
    /// </remarks>
    public static class ErrorDescriptions
    {
        /// <summary>error_description の文面を、地域化せずに引く</summary>
        /// <param name="name">リソースの名前（`nameof(Resources.ApplicationOAuthBearerTokenProvider.xxx)`）</param>
        /// <returns>既定の（英語の）文面</returns>
        public static string Of(string name)
        {
            return AppResources.ResourceManager.GetString(name, CultureInfo.InvariantCulture) ?? "";
        }

        /// <summary>
        /// エラー画面に出す文面：`Of` で引いた文面なら、要求の言語の文面に引き直す（それ以外はそのまま）
        /// </summary>
        /// <param name="description">error_description</param>
        /// <returns>画面に出す文面</returns>
        public static string ForScreen(string description)
        {
            if (string.IsNullOrEmpty(description))
            {
                return description;
            }

            ResourceSet invariant = AppResources.ResourceManager.GetResourceSet(CultureInfo.InvariantCulture, true, false);

            if (invariant == null)
            {
                return description;
            }

            foreach (DictionaryEntry entry in invariant)
            {
                if (entry.Value is string text && text == description)
                {
                    return AppResources.ResourceManager.GetString((string)entry.Key) ?? description;
                }
            }

            return description;
        }
    }
}
