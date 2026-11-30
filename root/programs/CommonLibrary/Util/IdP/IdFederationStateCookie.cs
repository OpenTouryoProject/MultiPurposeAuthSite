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
//* クラス名        ：IdFederationStateCookie
//* クラス日本語名  ：ID 連携の途中の状態を、改ざんできない形で Cookie に入れる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/30  玄人 幸道         新規（#449）
//**********************************************************************************

using System;
using System.Collections.Generic;

using Newtonsoft.Json;

/// <summary>MultiPurposeAuthSite.Util.IdP</summary>
namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// ID 連携（MPAS が RP・SP の役）の途中の状態を、改ざんできない形で Cookie に入れる（#449）。
    /// </summary>
    /// <remarks>
    /// **以前は、セッションに入れていた。** **上流からの戻りは、上流のサイトから始まる POST**
    /// （OIDC の `response_mode=form_post`・SAML2 の HTTP-POST Binding）なので、
    /// **上流が別のサイトにあると、セッションの Cookie（net10.0 は `SameSite=Strict`、net48 は `Lax`）が送られず、
    /// 戻りで状態を読めなかった**（#449。ブラウザのテスト `RT-449.1` で確かめた）。
    ///
    /// **状態だけを、`SameSite=None; Secure` の別の Cookie に移す**（セッションの Cookie の `SameSite` は変えない）。
    /// ASP.NET Core の外部ログインの相関の Cookie（`.AspNetCore.Correlation`）と同じ考え方である。
    ///
    /// | | |
    /// |---|---|
    /// | 包み方 | `AuthTimeCookie` と同じ（net10.0 : DataProtection ／ net48 : `MachineKey.Protect`）。**用途を分ける** |
    /// | 期限 | **中に書いた期限で判定する**（`Lifetime`）。Cookie の期限は目安でしかない |
    /// | 使い方 | **戻りで 1 回だけ読み、消す**（呼び出し側） |
    /// | 開けないとき | **無いものとして扱う**（書き換え・壊れ・鍵の交換・期限切れ）。**呼び出し側は、状態が無ければ断る** |
    ///
    /// **値は文字列だけ**である（日付に読み替えない。#403 と同じ）。
    /// </remarks>
    public static class IdFederationStateCookie
    {
        /// <summary>用途（包む鍵を分ける）</summary>
        private const string Purpose = "MultiPurposeAuthSite.IdFederationState.v1";

        /// <summary>期限を入れる鍵（状態の鍵と重ならない名前）</summary>
        private const string ExpiresKey = "__exp";

        /// <summary>
        /// 状態の寿命（上流でサインインし、同意するまでの時間）
        /// </summary>
        /// <remarks>**net48 版のセッションの既定の寿命（20 分）に合わせた。**</remarks>
        public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(20);

        /// <summary>読み書きの設定（**日付に読み替えない**）</summary>
        private static readonly JsonSerializerSettings Settings = new JsonSerializerSettings()
        {
            DateParseHandling = DateParseHandling.None
        };

        /// <summary>状態を包む</summary>
        /// <param name="values">状態（鍵と値）</param>
        /// <param name="nowUtc">いまの時刻（UTC）</param>
        /// <returns>Cookie の値</returns>
        public static string Protect(IDictionary<string, string> values, DateTime nowUtc)
        {
            Dictionary<string, string> payload = new Dictionary<string, string>(values);

            payload[ExpiresKey] = new DateTimeOffset(DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc).Add(Lifetime)).ToUnixTimeSeconds().ToString();

            return AuthTimeCookie.Protect(Purpose, JsonConvert.SerializeObject(payload, Settings));
        }

        /// <summary>状態を開く</summary>
        /// <param name="cookieValue">Cookie の値</param>
        /// <param name="nowUtc">いまの時刻（UTC）</param>
        /// <returns>状態（**開けない・期限切れなら null**）</returns>
        public static Dictionary<string, string> Unprotect(string cookieValue, DateTime nowUtc)
        {
            string json = AuthTimeCookie.Unprotect(Purpose, cookieValue);

            if (string.IsNullOrEmpty(json))
            {
                return null;
            }

            Dictionary<string, string> payload = null;

            try
            {
                payload = JsonConvert.DeserializeObject<Dictionary<string, string>>(json, Settings);
            }
            catch (JsonException)
            {
                return null;
            }

            long exp;

            if (payload == null
                || !payload.ContainsKey(ExpiresKey)
                || !long.TryParse(payload[ExpiresKey], out exp)
                || exp <= new DateTimeOffset(DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc)).ToUnixTimeSeconds())
            {
                //  **期限の無いもの・期限切れは、無いものとして扱う。**
                return null;
            }

            payload.Remove(ExpiresKey);

            return payload;
        }
    }
}
