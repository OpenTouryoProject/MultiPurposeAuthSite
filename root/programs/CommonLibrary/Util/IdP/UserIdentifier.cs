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
//* クラス名        ：UserIdentifier
//* クラス日本語名  ：利用者名とメアドの規則（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/24  玄人 幸道         新規（Const から移した。#294）
//*  2026/12/10  玄人 幸道         MaxLengthOfUserName・MaxLengthOfEmail で、外部から受けた名前とメアドの長さを見る NewUserNameFromExternal・IsWithinMaxLengthOfEmail を足した（#516）
//*  2026/12/10  玄人 幸道         外部から受けた連携の鍵の長さを見る IsWithinMaxLengthOfProviderKey を足した（#518）
//*  2027/01/02  玄人 幸道         利用者名に制御文字（C0・DEL・C1・U+2028・U+2029）を認めないようにし、外部の名前がメアドの @ より前になるときも確かめるようにした（ログの偽造。#657）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

/// <summary>MultiPurposeAuthSite.Util.IdP</summary>
namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>利用者名とメアドの規則（#151 の段階 3）</summary>
    /// <remarks>
    /// サインインの入力の見分け、利用者名の検査、メアドからの既定値の生成。
    /// 利用者名を運ぶクレームの名前は定数なので <c>Const.PreferredUserNameClaim</c> に在る。
    /// </remarks>
    public static class UserIdentifier
    {
        /// <summary>
        /// 入力された識別子が、メアドの形かどうか
        /// </summary>
        /// <param name="identifier">サインイン画面に入力された値</param>
        /// <returns>メアドの形なら true</returns>
        /// <remarks>
        /// **利用者名とメアドの両方でサインインできる。**
        /// どちらとして引くかを、**`@` を含むかどうか**で決める。
        ///
        /// **新しい利用者名に `@` を禁じている**ので（<see cref="IsValidUserName"/>）、
        /// **この判定は曖昧にならない。**
        ///
        /// > **既存の利用者名は書き換えていない。** 以前は「利用者名＝メアド」だったため、
        /// > **`@` を含む利用者名が残っている。**
        /// > その利用者は**メアドとして引かれる**が、**値が同じなので同じ利用者に当たる。**
        /// </remarks>
        public static bool LooksLikeEmail(string identifier)
        {
            return !string.IsNullOrEmpty(identifier) && identifier.Contains("@");
        }

        /// <summary>
        /// 利用者名として使える値かどうか（#151 の段階 3）
        /// </summary>
        /// <param name="userName">利用者名</param>
        /// <returns>使えるなら true</returns>
        /// <remarks>
        /// **`@` を含む利用者名を認めない。**
        /// 認めると、**サインインの入力がメアドなのか利用者名なのか決まらない。**
        ///
        /// **制御文字（<see cref="ContainsControlCharacter"/>）を含む利用者名を認めない**（#657。OWASP ASVS 5.0.0 2.2.1・16.4.1）。
        /// **以前は認めていた**ので、改行を含む利用者名でサインアップすると、その利用者名を書く操作ログの行が分かれ、偽の行を足せた（ログの偽造。CWE-117）。
        /// 操作ログは書き出しの口（<c>Logging.MyOperationTrace</c>）でも符号化する（既にいる利用者の名前でも行を分けない）。
        ///
        /// **新しく作る・変えるときだけ掛ける。**
        /// **既存の利用者名（以前の「利用者名＝メアド」）は、そのまま使い続けられる。**
        /// </remarks>
        public static bool IsValidUserName(string userName)
        {
            return !string.IsNullOrWhiteSpace(userName)
                && !userName.Contains("@")
                && !UserIdentifier.ContainsControlCharacter(userName);
        }

        /// <summary>
        /// 制御文字を含むか（#657）
        /// </summary>
        /// <param name="value">値</param>
        /// <returns>含むなら true（null・空は false）</returns>
        /// <remarks>
        /// **C0（U+0000〜U+001F。CR・LF・タブを含む）・DEL（U+007F）・C1（U+0080〜U+009F。NEL を含む）と、
        /// 行の区切り（U+2028）・段落の区切り（U+2029）。**
        /// ログを見る道具によっては、U+2028・U+2029 でも行が分かれるので、Open棟梁 の <c>LogSanitizer</c> が符号化する文字にそろえた。
        /// </remarks>
        public static bool ContainsControlCharacter(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }

            foreach (char c in value)
            {
                if (c <= '\u001F' || ('\u007F' <= c && c <= '\u009F') || c == '\u2028' || c == '\u2029')
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// メアドから、利用者名の既定値を作る（#151 の段階 3）
        /// </summary>
        /// <param name="email">メアド</param>
        /// <returns>`@` より前の部分（`@` が無ければ、そのまま）</returns>
        /// <remarks>
        /// **利用者名を別に決められない場面で使う。**
        ///
        /// | 使う場所 | なぜ |
        /// |---|---|
        /// | 管理者・テスト利用者の生成 | 設定にあるのは**メアドだけ**（`AdministratorUID`） |
        /// | 外部ログイン・ID 連携での新規作成 | 上流が返すのは `sub` と**メアド**で、利用者名は無い |
        ///
        /// **一意性は呼び出し側が確かめる。** ここは形を整えるだけ。
        /// </remarks>
        public static string UserNameFromEmail(string email)
        {
            if (string.IsNullOrEmpty(email))
            {
                return email;
            }

            int at = email.IndexOf('@');

            return (at > 0) ? email.Substring(0, at) : email;
        }

        /// <summary>
        /// 外部（ID 連携・外部ログイン）から受けた値で、新しく作る利用者の名前を決める（#516）
        /// </summary>
        /// <param name="preferredUserName">上流が示す利用者名（`preferred_username`・`uid`・外部ログインの名前）</param>
        /// <param name="email">上流から受けたメアド</param>
        /// <returns>利用者名。**画面の上限（<c>Const.MaxLengthOfUserName</c>）に収まる名前が無ければ null**</returns>
        /// <remarks>
        /// **上流の名前が使えれば、それ。使えなければメアドの「@」より前**（#151）。
        /// **長さは、画面（サインアップ・管理者の作成）と同じ上限にそろえる**（#516）。
        /// 画面を通らない経路で、画面では作れない長さの名前を作らないため（表示が崩れる）。
        /// 上流の名前が長すぎれば使わず、メアドの「@」より前も長すぎれば、作らない（null）。
        /// **メアドの「@」より前が制御文字を含むときも、作らない（null）**（#657。画面と同じく、制御文字を含む名前を作らない）。
        /// </remarks>
        public static string NewUserNameFromExternal(string preferredUserName, string email)
        {
            if (UserIdentifier.IsValidUserName(preferredUserName)
                && preferredUserName.Length <= Const.MaxLengthOfUserName)
            {
                return preferredUserName;
            }

            string fromEmail = UserIdentifier.UserNameFromEmail(email);

            if (UserIdentifier.ContainsControlCharacter(fromEmail))
            {
                return null;
            }

            if (string.IsNullOrEmpty(fromEmail) || fromEmail.Length <= Const.MaxLengthOfUserName)
            {
                // 空のメアドは、呼び出し側が「メアドが無い」として扱う（従来どおり）
                return fromEmail;
            }

            return null;
        }

        /// <summary>
        /// 外部から受けたメアドが、利用者の行に入る長さか（#516）
        /// </summary>
        /// <param name="email">メアド</param>
        /// <returns>入るなら true（空も true。「メアドが無い」は呼び出し側が扱う）</returns>
        /// <remarks>
        /// **利用者の行の Email の列の幅（<c>Const.MaxLengthOfEmail</c>）**。画面は入力の検証で断る（#515）が、
        /// ID 連携・外部ログインは画面を通らないので、ここで見る。
        /// </remarks>
        public static bool IsWithinMaxLengthOfEmail(string email)
        {
            return string.IsNullOrEmpty(email) || email.Length <= Const.MaxLengthOfEmail;
        }

        /// <summary>
        /// 外部から受けた連携の鍵（OIDC の sub・SAML2 の NameID・外部ログインの鍵）が、外部ログインの行に入る長さか（#518）
        /// </summary>
        /// <param name="providerKey">連携の鍵</param>
        /// <returns>入るなら true（空も true。「鍵が無い」は呼び出し側が扱う）</returns>
        /// <remarks>
        /// **UserLogins.ProviderKey の列の幅（<c>Const.MaxLengthOfProviderKey</c>）**。
        /// 仕様に従う上流の鍵は収まる。**仕様に従わない上流が長い鍵を返すと、DB のストアでは登録するところで失敗していた。**
        /// </remarks>
        public static bool IsWithinMaxLengthOfProviderKey(string providerKey)
        {
            return string.IsNullOrEmpty(providerKey) || providerKey.Length <= Const.MaxLengthOfProviderKey;
        }
    }
}
