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
//* クラス名        ：TwoFactorCodeLedger
//* クラス日本語名  ：使った 2FA のコードを記録して、もう一度使わせない（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#585）
//**********************************************************************************

using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Globalization;
using System.Threading;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// **使った 2FA のコード（Email・SMS・プッシュ・認証アプリ）を記録して、寿命の間にもう一度使わせない**（#585）。
    /// </summary>
    /// <remarks>
    /// **OWASP ASVS 5.0.0 6.5.1**：「lookup secrets, out-of-band authentication requests or codes, and time-based one-time passwords (TOTPs) are only successfully usable once」。
    /// **以前は部品（ASP.NET Identity）の既定のままで、確かめに通ったコードを、寿命の間は何度でも受けていた**（#569 の RT-569.6・.7 で測った）。
    ///
    /// | | |
    /// |---|---|
    /// | **どこで当てるか** | **利用者の管理の部品の `VerifyTwoFactorTokenAsync`**（net10.0 は `UserManagerCore`、net48 は `ApplicationUserManager`）。2FA のサインイン（すべての手段）と、認証アプリを有効にするときのコードの確かめが、ここを通る |
    /// | **何を記録するか** | **利用者・手段・コードの組の指紋**（`UsedOnceProvider`。名前の空間は `Kind`）。**コードは数に直してから**（部品は先頭の 0・空白・`-` を除いて数として比べるので、文字のままでは別のコードとして通る） |
    /// | **いつ記録するか** | **部品の確かめに通った後**（誤ったコードで記録を焼かせない） |
    /// | **いつまで持つか** | **コードが通らなくなるまで**（`KeepOf`） |
    ///
    /// - **確かめるだけの口**（プッシュの承認の口 `/2fa_result`。承認したコードで、待っているブラウザがサインインする）は、**`VerifyOnly` の範囲の中で確かめ、記録しない**
    /// - **Email・SMS・プッシュのコードは、3 分の刻みで決まる**（同じ刻みの中で送り直しても、同じコードが届く）。**使った後は、次の刻みまで、そのコードではサインインできない**
    /// - **記録できない（表が無い・繋がらない）なら、通さない**（2FA でサインインできなくなる。`UsedOnceProvider`）
    /// - **電話番号の変更のコードには当てない**（変更すると SecurityStamp が変わり、部品の作るコードが通らなくなる）
    /// </remarks>
    public static class TwoFactorCodeLedger
    {
        /// <summary>名前の空間</summary>
        public const string Kind = "2fa-code";

        /// <summary>認証アプリ（TOTP）の手段の名前（net10.0 の部品の既定）</summary>
        public const string AuthenticatorProvider = "Authenticator";

        /// <summary>Email・SMS・プッシュのコードを持つ長さ</summary>
        /// <remarks>
        /// **部品は 3 分の刻みの前後 2 刻みを受ける**（作られてから最長でおよそ 9 分通る）ので、それより長くする。
        /// </remarks>
        public static readonly TimeSpan CodeKeep = TimeSpan.FromMinutes(10);

        /// <summary>認証アプリのコードを持つ長さ</summary>
        /// <remarks>
        /// **30 秒の刻みの前後 1 刻みを受ける**（`NarrowAuthenticatorTokenProvider`。コードが通るのは最長でおよそ 90 秒）ので、それより長くする。
        /// </remarks>
        public static readonly TimeSpan AuthenticatorKeep = TimeSpan.FromMinutes(3);

        /// <summary>確かめるだけで記録しない範囲の中か</summary>
        private static readonly AsyncLocal<bool> InVerifyOnly = new AsyncLocal<bool>();

        /// <summary>確かめるだけで記録しない範囲を始める（`using` で閉じる）</summary>
        /// <returns>範囲を閉じるもの</returns>
        public static IDisposable VerifyOnly()
        {
            return new VerifyOnlyScope();
        }

        /// <summary>確かめに通ったコードを、使ったものとして記録する</summary>
        /// <param name="userId">利用者の ID</param>
        /// <param name="provider">手段（部品の 2FA のプロバイダの名前）</param>
        /// <param name="code">コード（利用者が入れたもの）</param>
        /// <param name="now">いまの時刻（この機械の時刻）</param>
        /// <returns>**初めて使うなら true。** **使ったことがある、または記録できなければ false。** 確かめるだけの範囲の中では、記録せずに true</returns>
        public static bool TryUse(string userId, string provider, string code, DateTime now)
        {
            if (TwoFactorCodeLedger.InVerifyOnly.Value)
            {
                return true;
            }

            return UsedOnceProvider.TryRecord(
                TwoFactorCodeLedger.Kind,
                UsedOnceProvider.CreateId(userId, provider, TwoFactorCodeLedger.Normalize(code)),
                now.Add(TwoFactorCodeLedger.KeepOf(provider)));
        }

        /// <summary>コードを、部品が比べる形（数）に直す</summary>
        /// <param name="code">コード</param>
        /// <returns>数の文字列。数にならなければ、そのまま（部品の確かめに通らない）</returns>
        /// <remarks>
        /// **部品の比べ方に合わせる**：net10.0 の認証アプリは空白と `-` を除いてから、どの手段も `int.TryParse` で数にして比べる
        /// （`012345`・` 12345`・`12 345` は、どれも 12345 として通る）。
        /// </remarks>
        public static string Normalize(string code)
        {
            if (string.IsNullOrEmpty(code))
            {
                return code;
            }

            string s = code.Replace(" ", "").Replace("-", "");

            if (int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int n))
            {
                return n.ToString(CultureInfo.InvariantCulture);
            }

            return code;
        }

        /// <summary>手段ごとの、記録を持つ長さ</summary>
        /// <param name="provider">手段</param>
        /// <returns>持つ長さ</returns>
        public static TimeSpan KeepOf(string provider)
        {
            return string.Equals(provider, TwoFactorCodeLedger.AuthenticatorProvider, StringComparison.Ordinal)
                ? TwoFactorCodeLedger.AuthenticatorKeep : TwoFactorCodeLedger.CodeKeep;
        }

        /// <summary>確かめるだけの範囲</summary>
        private sealed class VerifyOnlyScope : IDisposable
        {
            /// <summary>始める前の値</summary>
            private readonly bool Previous;

            /// <summary>範囲を始める</summary>
            public VerifyOnlyScope()
            {
                this.Previous = TwoFactorCodeLedger.InVerifyOnly.Value;
                TwoFactorCodeLedger.InVerifyOnly.Value = true;
            }

            /// <summary>範囲を閉じる</summary>
            public void Dispose()
            {
                TwoFactorCodeLedger.InVerifyOnly.Value = this.Previous;
            }
        }
    }
}
