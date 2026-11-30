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
//* クラス名        ：Saml2PendingRequestCookie
//* クラス日本語名  ：サインインを待つ SAML2 の POST の要求を、改ざんできない形で Cookie に預ける
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/30  玄人 幸道         新規（#448）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;

using Newtonsoft.Json;

/// <summary>MultiPurposeAuthSite.Util.IdP</summary>
namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// サインインを待つ SAML2 の POST の要求（`SAMLRequest`・`RelayState`）を、改ざんできない形で Cookie に預ける（#448）。
    /// </summary>
    /// <remarks>
    /// **HTTP-POST Binding の要求は、本文に在る。** **未サインインでサインインの画面へ送ると、戻り先（パスとクエリ）に残らず、
    /// サインインの後に要求が消えていた**（#448。HTTP-Redirect Binding はクエリに在るので残る）。
    /// **POST と Redirect は署名の置き場所が違う**（XML の中・クエリ）ので、OIDC の POST の認可要求（#359）のように GET へ詰め替えられない。
    ///
    /// | | |
    /// |---|---|
    /// | 中身 | `SAMLRequest`（**Base64 を解いた XML を Deflate で縮める**）と `RelayState` |
    /// | 包み方 | `AuthTimeCookie` と同じ（net10.0 : DataProtection ／ net48 : `MachineKey.Protect`）。**用途を分ける** |
    /// | 期限 | **中に書いた期限で判定する**（`Lifetime`） |
    /// | 大きさ | **Cookie の値が `MaxCookieValueLength` を超えるなら預けない**（ブラウザは約 4KB を超える Cookie を捨てる） |
    /// | 使い方 | **サインインの後に 1 回だけ読み、消す**（呼び出し側）。**読んだ要求は、署名から確かめ直す** |
    /// </remarks>
    public static class Saml2PendingRequestCookie
    {
        /// <summary>用途（包む鍵を分ける）</summary>
        private const string Purpose = "MultiPurposeAuthSite.Saml2PendingRequest.v1";

        /// <summary>要求の鍵</summary>
        private const string RequestKey = "req";

        /// <summary>RelayState の鍵</summary>
        private const string RelayStateKey = "rs";

        /// <summary>期限の鍵</summary>
        private const string ExpiresKey = "exp";

        /// <summary>預けてからサインインを終えるまでの寿命</summary>
        /// <remarks>**ID 連携の途中の状態（`IdFederationStateCookie`）と同じ 20 分。**</remarks>
        public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(20);

        /// <summary>Cookie の値の上限（文字数）</summary>
        /// <remarks>**ブラウザの上限（名前と値で約 4KB）に、名前と属性の分の余裕を残す。**</remarks>
        public const int MaxCookieValueLength = 3800;

        /// <summary>読み書きの設定（**日付に読み替えない**）</summary>
        private static readonly JsonSerializerSettings Settings = new JsonSerializerSettings()
        {
            DateParseHandling = DateParseHandling.None
        };

        /// <summary>要求を包む</summary>
        /// <param name="samlRequest">POST で受けた `SAMLRequest`（Base64）</param>
        /// <param name="relayState">`RelayState`</param>
        /// <param name="nowUtc">いまの時刻（UTC）</param>
        /// <returns>Cookie の値（**Base64 として読めない・大きすぎるなら null**）</returns>
        public static string Protect(string samlRequest, string relayState, DateTime nowUtc)
        {
            byte[] xml = null;

            try
            {
                xml = Convert.FromBase64String(samlRequest ?? "");
            }
            catch (FormatException)
            {
                return null;
            }

            Dictionary<string, string> payload = new Dictionary<string, string>()
            {
                { RequestKey, Convert.ToBase64String(Saml2PendingRequestCookie.Deflate(xml)) },
                { RelayStateKey, relayState ?? "" },
                { ExpiresKey, new DateTimeOffset(DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc).Add(Lifetime)).ToUnixTimeSeconds().ToString() }
            };

            string value = AuthTimeCookie.Protect(Purpose, JsonConvert.SerializeObject(payload, Settings));

            return (value != null && value.Length <= MaxCookieValueLength) ? value : null;
        }

        /// <summary>要求を開く</summary>
        /// <param name="cookieValue">Cookie の値</param>
        /// <param name="nowUtc">いまの時刻（UTC）</param>
        /// <param name="samlRequest">`SAMLRequest`（Base64。POST で受けたときと同じ形）</param>
        /// <param name="relayState">`RelayState`</param>
        /// <returns>開けたか（**開けない・期限切れなら false**）</returns>
        public static bool Unprotect(string cookieValue, DateTime nowUtc, out string samlRequest, out string relayState)
        {
            samlRequest = null;
            relayState = null;

            string json = AuthTimeCookie.Unprotect(Purpose, cookieValue);

            if (string.IsNullOrEmpty(json))
            {
                return false;
            }

            try
            {
                Dictionary<string, string> payload =
                    JsonConvert.DeserializeObject<Dictionary<string, string>>(json, Settings);

                long exp;

                if (payload == null
                    || !payload.ContainsKey(RequestKey)
                    || !payload.ContainsKey(ExpiresKey)
                    || !long.TryParse(payload[ExpiresKey], out exp)
                    || exp <= new DateTimeOffset(DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc)).ToUnixTimeSeconds())
                {
                    //  **期限の無いもの・期限切れは、無いものとして扱う。**
                    return false;
                }

                samlRequest = Convert.ToBase64String(
                    Saml2PendingRequestCookie.Inflate(Convert.FromBase64String(payload[RequestKey])));

                relayState = payload.ContainsKey(RelayStateKey) ? payload[RelayStateKey] : "";

                return true;
            }
            catch (Exception e) when (e is JsonException || e is FormatException || e is InvalidDataException)
            {
                samlRequest = null;
                relayState = null;

                return false;
            }
        }

        /// <summary>縮める</summary>
        private static byte[] Deflate(byte[] data)
        {
            using (MemoryStream output = new MemoryStream())
            {
                using (DeflateStream deflate = new DeflateStream(output, CompressionMode.Compress))
                {
                    deflate.Write(data, 0, data.Length);
                }

                return output.ToArray();
            }
        }

        /// <summary>戻す</summary>
        private static byte[] Inflate(byte[] data)
        {
            using (MemoryStream input = new MemoryStream(data))
            using (DeflateStream inflate = new DeflateStream(input, CompressionMode.Decompress))
            using (MemoryStream output = new MemoryStream())
            {
                inflate.CopyTo(output);

                return output.ToArray();
            }
        }
    }
}
