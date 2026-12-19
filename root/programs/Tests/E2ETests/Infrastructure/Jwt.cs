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
//* クラス名        ：Jwt
//* クラス日本語名  ：JWTのデコードと、ハッシュ値の計算（テスト用）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/08  玄人 幸道         新規（E2Eテスト基盤）
//*  2026/09/10  玄人 幸道         c_hash / at_hash の計算を追加（拡張仕様のテスト）
//*  2026/12/03  玄人 幸道         c_hash / at_hash を、id_token の alg のハッシュで計算する版を追加（#453）
//*  2026/12/20  玄人 幸道         アクセス トークンの scope（空白区切り）を一覧で返す Scopes を足した（#589）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// JWTのヘッダ・ペイロードを取り出し、c_hash / at_hash に入るべき値を計算する。
    ///
    /// 検証（署名・exp）は行わない（署名の検証は Jwks）。ブラックボックス テストとして、
    /// 実装側のJWTライブラリを使わずに、独立してデコード・計算する
    /// （同じコードで作って同じコードで読むと、型の誤りを検出できないため）。
    /// </summary>
    public static class Jwt
    {
        /// <summary>ヘッダを返す</summary>
        /// <param name="jwt">JWT</param>
        /// <returns>ヘッダのJSON</returns>
        public static JsonElement Header(string jwt)
        {
            return Part(jwt, 0);
        }

        /// <summary>ペイロードを返す</summary>
        /// <param name="jwt">JWT</param>
        /// <returns>ペイロードのJSON</returns>
        public static JsonElement Payload(string jwt)
        {
            return Part(jwt, 1);
        }

        /// <summary>クレームの JsonValueKind を返す（無ければ Undefined）</summary>
        /// <param name="claimSet">クレーム セット</param>
        /// <param name="name">クレーム名</param>
        /// <returns>JsonValueKind</returns>
        public static JsonValueKind KindOf(JsonElement claimSet, string name)
        {
            JsonElement value;
            return claimSet.TryGetProperty(name, out value) ? value.ValueKind : JsonValueKind.Undefined;
        }

        /// <summary>クレームが存在するか</summary>
        /// <param name="claimSet">クレーム セット</param>
        /// <param name="name">クレーム名</param>
        /// <returns>存在すれば true</returns>
        public static bool Has(JsonElement claimSet, string name)
        {
            JsonElement value;
            return claimSet.TryGetProperty(name, out value);
        }

        /// <summary>クレームを文字列で返す（無ければ null）</summary>
        /// <param name="claimSet">クレーム セット</param>
        /// <param name="name">クレーム名</param>
        /// <returns>値</returns>
        public static string String(JsonElement claimSet, string name)
        {
            JsonElement value;

            if (!claimSet.TryGetProperty(name, out value))
            {
                return null;
            }

            return (value.ValueKind == JsonValueKind.String) ? value.GetString() : value.ToString();
        }

        /// <summary>配列のクレームを、文字列の一覧で返す（無い・配列でなければ空）</summary>
        /// <param name="claimSet">クレーム セット</param>
        /// <param name="name">クレーム名（roles など）</param>
        /// <returns>値の一覧（クレームの順のまま）</returns>
        public static List<string> Strings(JsonElement claimSet, string name)
        {
            List<string> list = new List<string>();
            JsonElement value;

            if (claimSet.TryGetProperty(name, out value) && value.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in value.EnumerateArray())
                {
                    list.Add((item.ValueKind == JsonValueKind.String) ? item.GetString() : item.ToString());
                }
            }

            return list;
        }

        /// <summary>アクセス トークンの `scope`（空白区切りの文字列）を、範囲の一覧で返す（無い・文字列でなければ空）（#589）</summary>
        /// <param name="claimSet">クレーム セット</param>
        /// <returns>範囲の一覧（並びのまま）</returns>
        /// <remarks>**独自の `scopes`（配列）は #589 で消した。** 範囲は RFC 9068 §2.2.3 の `scope` だけで読む。</remarks>
        public static List<string> Scopes(JsonElement claimSet)
        {
            JsonElement value;

            if (claimSet.TryGetProperty("scope", out value) && value.ValueKind == JsonValueKind.String)
            {
                return new List<string>(value.GetString().Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries));
            }

            return new List<string>();
        }

        /// <summary>
        /// c_hash / at_hash / s_hash に入るべき値を計算する。
        ///
        /// OIDC Core §3.3.2.11 : 値の ASCII 表現を、id_token の alg に対応するハッシュ
        /// （RS256 なら SHA-256）にかけ、**左半分**を BASE64URL にしたもの。
        /// 実装側の IdToken.CreateHash は使わない（同じコードで作って同じコードで確かめないため）。
        /// </summary>
        /// <param name="value">code / access_token / state</param>
        /// <returns>ハッシュ値（BASE64URL）</returns>
        public static string HalfHash(string value)
        {
            return Jwt.HalfHash(value, "RS256");
        }

        /// <summary>
        /// c_hash / at_hash / s_hash に入るべき値を、id_token の alg のハッシュで計算する（#453）。
        ///
        /// OIDC Core §3.1.3.6（at_hash）・§3.3.2.11（c_hash）・FAPI 1.0 Advanced §5.1.1（s_hash） :
        /// alg の末尾の数（256・384・512）が、ハッシュ（SHA-256・384・512）を決める。
        /// 実装側の IdToken.CreateHash は使わない（同じコードで作って同じコードで確かめないため）。
        /// </summary>
        /// <param name="value">code / access_token / state</param>
        /// <param name="alg">id_token の JOSE ヘッダの alg（RS・PS・ES の 256 / 384 / 512）</param>
        /// <returns>ハッシュ値（BASE64URL）</returns>
        public static string HalfHash(string value, string alg)
        {
            HashAlgorithm sha;

            if (alg != null && alg.EndsWith("384", StringComparison.Ordinal))
            {
                sha = SHA384.Create();
            }
            else if (alg != null && alg.EndsWith("512", StringComparison.Ordinal))
            {
                sha = SHA512.Create();
            }
            else if (alg != null && alg.EndsWith("256", StringComparison.Ordinal))
            {
                sha = SHA256.Create();
            }
            else
            {
                throw new ArgumentException("ハッシュの決まらない alg です：" + (alg ?? "null"), "alg");
            }

            using (sha)
            {
                byte[] hash = sha.ComputeHash(Encoding.ASCII.GetBytes(value));
                byte[] half = new byte[hash.Length / 2];
                Array.Copy(hash, half, half.Length);

                return Base64Url.Encode(half);
            }
        }

        /// <summary>指定位置のパートをJSONとして返す</summary>
        /// <param name="jwt">JWT</param>
        /// <param name="index">0=ヘッダ, 1=ペイロード</param>
        /// <returns>JSON</returns>
        private static JsonElement Part(string jwt, int index)
        {
            if (string.IsNullOrEmpty(jwt))
            {
                throw new ArgumentException("JWTが空です。", "jwt");
            }

            string[] parts = jwt.Split('.');

            if (parts.Length < 2)
            {
                throw new ArgumentException("JWTの形式ではありません（'.' が足りません）。", "jwt");
            }

            byte[] json = Base64Url.Decode(parts[index]);

            // JsonDocument は Dispose 後に無効になるため、
            // クローンした JsonElement を返す。
            using (JsonDocument doc = JsonDocument.Parse(Encoding.UTF8.GetString(json)))
            {
                return doc.RootElement.Clone();
            }
        }
    }
}
