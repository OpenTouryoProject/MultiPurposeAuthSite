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
//* クラス名        ：LdapFilter
//* クラス日本語名  ：LDAP の検索フィルタの値のエスケープ（サンプル）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#641）
//**********************************************************************************

using System.Text;

namespace MultiPurposeAuthSite.Samples.LdapUserDirectory
{
    /// <summary>LDAP の検索フィルタに埋め込む値を、エスケープする（RFC 4515 §3）</summary>
    /// <remarks>
    /// **差し込み口（`IExternalUserDirectory`）の引数は、外から来た値**（サインインの画面の入力・トークンの `sub`）なので、
    /// **フィルタにそのまま埋め込むと、`*`・`(`・`)` で別の利用者に当たる**（LDAP インジェクション）。
    /// **RFC 4515 §3 の必須（`\`・`*`・`(`・`)`・NUL）に加え、ASCII の表示できる文字の外（制御文字・非 ASCII）も、UTF-8 のバイトごとに `\hh` にする**（どのサーバでも同じ意味になる）。
    /// </remarks>
    public static class LdapFilter
    {
        /// <summary>フィルタの値（assertion value）として、エスケープする</summary>
        /// <param name="value">値</param>
        /// <returns>エスケープした値（null は空）</returns>
        public static string Escape(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "";
            }

            StringBuilder sb = new StringBuilder();

            foreach (byte b in Encoding.UTF8.GetBytes(value))
            {
                if (b == 0x00 || b == 0x28 || b == 0x29 || b == 0x2A || b == 0x5C || b < 0x20 || b >= 0x7F)
                {
                    sb.Append('\\').Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
                }
                else
                {
                    sb.Append((char)b);
                }
            }

            return sb.ToString();
        }
    }
}
