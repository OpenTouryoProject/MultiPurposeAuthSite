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
//* クラス名        ：PhoneNumberFormat
//* クラス日本語名  ：電話番号の形（E.164）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規（#479）
//**********************************************************************************

using System.Text;
using System.Text.RegularExpressions;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// **電話番号を、E.164 の形（`+` と国番号から始まる数字だけ）にそろえる**（#479）。
    /// </summary>
    /// <remarks>
    /// **OIDC Core 1.0 §5.1**（`phone_number_verified`）：「When true, the phone_number Claim MUST be in E.164 format」。
    /// **以前は、画面の入力（`[Phone]` 属性の緩い確かめだけ）をそのまま保存してクレームに出し、**
    /// **SMS は保存した値の先頭に `+` を付けて送っていた**ので、確かめ済みの番号が `+` の無い形で出ていた。
    ///
    /// - **入力（電話番号の画面）でそろえて保存する。** SMS もクレームも、保存した値をそのまま使う
    /// - **区切り（空白・`-`・`(`・`)`・`.`）だけを取り除く。** 国番号は補わない（国ごとの規則を持たない。#479 で決めた）
    /// - **内線（RFC 3966 の `;ext=`）は受けない**（SMS を送れないため）
    /// - **数字は ASCII だけ**（`\d` は全角の数字にも当たるので使わない）
    /// - **保存済みの値は直さない**（#479 で、移す運用の値は無いと決めた）
    /// </remarks>
    public static class PhoneNumberFormat
    {
        /// <summary>E.164：`+`、先頭が 1〜9 の国番号から始まる、合わせて 15 桁までの数字</summary>
        /// <remarks>**末尾は `\z`**（`$` は末尾の改行の前にも当たる）。</remarks>
        private static readonly Regex E164 = new Regex("^\\+[1-9][0-9]{1,14}\\z", RegexOptions.CultureInvariant);

        /// <summary>E.164 の形か</summary>
        /// <param name="value">値</param>
        /// <returns>E.164 の形なら true</returns>
        public static bool IsE164(string value)
        {
            return !string.IsNullOrEmpty(value) && PhoneNumberFormat.E164.IsMatch(value);
        }

        /// <summary>入力を E.164 の形にそろえる</summary>
        /// <param name="input">入力（区切りを含んでよい）</param>
        /// <param name="e164">E.164 の形（そろえられなければ null）</param>
        /// <returns>そろえられたら true</returns>
        public static bool TryNormalize(string input, out string e164)
        {
            e164 = null;

            if (string.IsNullOrEmpty(input))
            {
                return false;
            }

            StringBuilder sb = new StringBuilder(input.Length);

            foreach (char c in input.Trim())
            {
                if (c == ' ' || c == '-' || c == '(' || c == ')' || c == '.')
                {
                    continue;
                }

                sb.Append(c);
            }

            string candidate = sb.ToString();

            if (!PhoneNumberFormat.IsE164(candidate))
            {
                return false;
            }

            e164 = candidate;
            return true;
        }
    }
}
